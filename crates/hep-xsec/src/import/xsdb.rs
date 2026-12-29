use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::import::pack_writer::{ImportSource, PackWriter};
use crate::import::{parse_order_label, sanitize_slug, ImportMeta, JsonObject};
use crate::process::{validate_slug, SqrtSGeV};
use crate::provenance::SourceKind;
use crate::unc::{TotalRule, UncKind};
use crate::units::{split_unit_suffix, XsecUnit};
use crate::util::{sha256_hex, strip_prefix_ignore_case};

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

    let haystack = haystack.to_ascii_lowercase();
    let needle = campaign.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    let starts_sub_era = |tail: &str| {
        tail.strip_prefix(['_', '-']).is_some_and(|rest| {
            SUB_ERA_TOKENS.iter().any(|era| {
                rest.strip_prefix(era)
                    .is_some_and(|after| !after.starts_with(char::is_alphanumeric))
                    && !needle.ends_with(era)
            })
        })
    };

    let mut rest = haystack.as_str();
    while let Some(start) = rest.find(&needle) {
        let tail = &rest[start + needle.len()..];
        if !tail.starts_with(char::is_alphanumeric) && !starts_sub_era(tail) {
            return true;
        }
        // Search again from the character after this occurrence began.
        let mut remaining = rest[start..].chars();
        remaining.next();
        rest = remaining.as_str();
    }
    false
}

/// Parse and sanitize an offline CMS XSDB JSON payload (`[ {...}, ... ]`, `{ "records": [...] }`,
/// or `{ "data": [...] }`) without touching the filesystem or network.
pub fn parse_xsdb_json(input: &str) -> Result<XsdbSanitizeReport> {
    let root: Value = serde_json::from_str(input)?;
    let entries = match &root {
        Value::Array(entries) => entries,
        Value::Object(map) => ["records", "data"]
            .iter()
            .find_map(|key| map.get(*key)?.as_array())
            .ok_or_else(|| {
                XsecError::import(
                    "xsdb",
                    "expected JSON array or object containing a 'records' or 'data' array",
                )
            })?,
        _ => {
            return Err(XsecError::import(
                "xsdb",
                "expected top-level JSON array or object",
            ))
        }
    };

    let mut report = XsdbSanitizeReport {
        input_sha256: Some(sha256_hex(input.as_bytes())),
        ..XsdbSanitizeReport::default()
    };
    for (index, entry) in entries.iter().enumerate() {
        match parse_record(index, entry, &mut report.warnings) {
            Ok(record) => report.records.push(record),
            Err(issue) => report.quarantined.push(issue),
        }
    }
    Ok(report)
}

/// Read one XSDB entry. Returns the reason to quarantine it when it has no usable name or cross
/// section; problems with optional fields only add `warnings`.
fn parse_record(
    index: usize,
    entry: &Value,
    warnings: &mut Vec<XsdbIssue>,
) -> std::result::Result<XsdbRecord, XsdbIssue> {
    let issue = |process_name: &str, code: &str, message: String| XsdbIssue {
        index,
        process_name: process_name.to_string(),
        code: code.to_string(),
        message,
    };
    let unnamed = format!("<row:{index}>");

    let fields = entry.as_object().ok_or_else(|| {
        issue(
            &unnamed,
            "XSDB_NON_OBJECT_ROW",
            "XSDB entry is not a JSON object".to_string(),
        )
    })?;
    let process_name =
        first_text(fields, &["process_name", "process", "name", "DAS"]).ok_or_else(|| {
            issue(
                &unnamed,
                "XSDB_MISSING_PROCESS_NAME",
                "XSDB entry has empty or missing process_name".to_string(),
            )
        })?;

    let xsec =
        first_field(fields, &["cross_section", "crossSection", "xsec"]).ok_or_else(|| {
            issue(
                &process_name,
                "XSDB_MISSING_XSEC",
                "quarantined record missing cross_section field".to_string(),
            )
        })?;
    let cross_section_pb = parse_xsec_pb(xsec).map_err(|reason| {
        issue(
            &process_name,
            "XSDB_INVALID_XSEC",
            format!("quarantined invalid cross_section: {reason}"),
        )
    })?;
    if !(cross_section_pb.is_finite() && cross_section_pb > 0.0) {
        return Err(issue(
            &process_name,
            "XSDB_ZERO_OR_NONPOSITIVE_XSEC",
            format!("quarantined non-positive or non-finite cross_section={cross_section_pb}"),
        ));
    }

    let mut warn = |code: &str, message: String| warnings.push(issue(&process_name, code, message));

    let unc = first_field(
        fields,
        &["total_uncertainty", "totalUncertainty", "uncertainty"],
    )
    .map_or(Ok(None), |value| parse_uncertainty(value, cross_section_pb))
    .unwrap_or_else(|reason| {
        warn(
            "XSDB_INVALID_UNCERTAINTY",
            format!("ignoring invalid total_uncertainty: {reason}"),
        );
        None
    });

    let k_factor = match optional_float(fields, &["kFactor", "k_factor", "kfactor"]) {
        Ok(Some(k)) if k > 0.0 => Some(k),
        Ok(Some(k)) => {
            warn(
                "XSDB_INVALID_KFACTOR",
                format!("non-positive kFactor={k} in XSDB record"),
            );
            None
        }
        Ok(None) => {
            warn(
                "XSDB_MISSING_KFACTOR",
                "empty or missing kFactor in XSDB record".to_string(),
            );
            None
        }
        Err(raw) => {
            warn(
                "XSDB_INVALID_KFACTOR",
                format!("unparseable kFactor '{raw}' in XSDB record"),
            );
            None
        }
    };

    let filter_eff_keys = ["filter_efficiency", "filterEfficiency", "genFiltEff"];
    let filter_efficiency = match optional_float(fields, &filter_eff_keys) {
        Ok(Some(eff)) if eff > 0.0 && eff <= 1.0 + 1e-9 => Some(eff),
        Ok(Some(eff)) => {
            warn(
                "XSDB_INVALID_FILTER_EFF",
                format!("out-of-range filter_efficiency={eff}"),
            );
            None
        }
        Ok(None) => None,
        Err(raw) => {
            warn(
                "XSDB_INVALID_FILTER_EFF",
                format!("unparseable filter_efficiency '{raw}'"),
            );
            None
        }
    };

    let dataset = first_text(fields, &["dataset", "dataset_name", "DAS", "das"]);
    let mcm_prepid = first_text(fields, &["MCM", "mcm", "prepid", "mcm_prepid"]);
    let campaign = first_text(fields, &["campaign", "era"])
        .or_else(|| dataset.as_deref().and_then(campaign_from_das_path))
        .or_else(|| mcm_prepid.as_deref().and_then(campaign_from_prepid));

    Ok(XsdbRecord {
        process_name,
        dataset,
        campaign,
        cross_section_pb,
        total_uncertainty_rel: unc.map(|(rel, _)| rel),
        total_uncertainty_pb: unc.map(|(_, abs_pb)| abs_pb),
        k_factor,
        filter_efficiency,
        energy_tev: first_field(fields, &["energy", "sqrt_s_tev", "energy_tev"])
            .and_then(parse_energy_tev),
        accuracy: first_text(fields, &["accuracy", "order"]),
        mcm_prepid,
        source_index: Some(index),
    })
}

impl XsdbRecord {
    fn matches_campaign(&self, campaign: &str) -> bool {
        if let Some(own) = &self.campaign {
            return campaign_matches(own, campaign);
        }
        [
            self.dataset.as_deref(),
            self.mcm_prepid.as_deref(),
            Some(&self.process_name),
        ]
        .into_iter()
        .flatten()
        .any(|text| campaign_matches(text, campaign))
    }

    /// Trimmed campaign tag, if present and non-empty.
    fn campaign_tag(&self) -> Option<&str> {
        self.campaign
            .as_deref()
            .map(str::trim)
            .filter(|campaign| !campaign.is_empty())
    }

    fn campaign_or(&self, placeholder: &'static str) -> &str {
        self.campaign.as_deref().unwrap_or(placeholder)
    }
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
            .filter(|r| campaign.is_none_or(|campaign| r.matches_campaign(campaign)))
            .collect();

        match matches[..] {
            [] => Err(XsecError::UnknownProcess {
                query: match campaign {
                    Some(c) => format!("{process_name} (campaign={c})"),
                    None => process_name.to_string(),
                },
                sqrt_s_gev: 0,
            }),
            [record] => Ok(record),
            _ => Err(XsecError::AmbiguousMatch {
                target: match campaign {
                    Some(c) => format!("{process_name}@{c}"),
                    None => process_name.to_string(),
                },
                candidates: matches
                    .iter()
                    .map(|r| {
                        format!(
                            "{} [campaign={}, mcm={}, xsec_pb={}]",
                            r.process_name,
                            r.campaign_or("<no-campaign>"),
                            r.mcm_prepid.as_deref().unwrap_or("<no-prepid>"),
                            r.cross_section_pb
                        )
                    })
                    .collect(),
            }),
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
        let source = ImportSource {
            importer: "xsdb",
            key: "xsdb",
            kind: SourceKind::Database,
            see_also: "CMS XSDB offline export",
        };
        let mut pack = PackWriter::new(pack_id, edition, sqrt_s_tev, source, meta)?;

        for (slug, record) in self.records_by_slug()? {
            let energy = record.energy_tev.unwrap_or(sqrt_s_tev);
            SqrtSGeV::from_tev(energy)?;
            let order = parse_order_label(record.accuracy.as_deref().unwrap_or("XSDB record"));
            pack.process(&slug, energy, &order, &[], XsecUnit::Pb);
            pack.number("value", record.cross_section_pb);
            pack.string("x-process-name", &record.process_name);
            pack.optional_string("x-campaign", record.campaign.as_deref());
            pack.optional_string("x-dataset", record.dataset.as_deref());
            pack.optional_number("x-k-factor", record.k_factor);
            pack.optional_number("x-filter-efficiency", record.filter_efficiency);
            pack.optional_string("x-mcm-prepid", record.mcm_prepid.as_deref());

            let mut location = format!("process_name={}", record.process_name);
            if let Some(index) = record.source_index {
                location = format!("record[{index}] ({location})");
            }
            pack.origin(&location, None);
            if let Some(rel) = record.total_uncertainty_rel {
                pack.uncertainty(UncKind::Rel, TotalRule::Given, "total", (rel, rel));
            }
        }
        Ok(pack.finish())
    }

    /// Assigns each record a unique pack slug, appending the campaign when a process name repeats.
    fn records_by_slug(&self) -> Result<BTreeMap<String, &XsdbRecord>> {
        let mut by_name: BTreeMap<&str, Vec<&XsdbRecord>> = BTreeMap::new();
        for record in &self.records {
            by_name
                .entry(&record.process_name)
                .or_default()
                .push(record);
        }

        let mut by_slug: BTreeMap<String, &XsdbRecord> = BTreeMap::new();
        for (name, group) in by_name {
            let name_slug = sanitize_slug(name, "xsdb");
            if let [record] = group[..] {
                validate_slug(&name_slug)?;
                if let Some(prev) = by_slug.insert(name_slug.clone(), record) {
                    return Err(XsecError::AmbiguousMatch {
                        target: name_slug,
                        candidates: vec![prev.process_name.clone(), record.process_name.clone()],
                    });
                }
                continue;
            }

            // Records sharing a process name must each carry their own campaign.
            let mut seen = BTreeSet::new();
            let campaigns: Option<Vec<&str>> = group
                .iter()
                .map(|record| {
                    record
                        .campaign_tag()
                        .filter(|campaign| seen.insert(campaign.to_ascii_lowercase()))
                })
                .collect();
            let Some(campaigns) = campaigns else {
                return Err(XsecError::AmbiguousMatch {
                    target: name.to_string(),
                    candidates: group
                        .iter()
                        .map(|r| {
                            format!(
                                "{} [campaign={}, xsec_pb={}]",
                                r.process_name,
                                r.campaign_or("<none>"),
                                r.cross_section_pb
                            )
                        })
                        .collect(),
                });
            };
            for (record, campaign) in group.into_iter().zip(campaigns) {
                let slug = format!("{name_slug}_{}", sanitize_slug(campaign, "camp"));
                validate_slug(&slug)?;
                if let Some(prev) = by_slug.insert(slug.clone(), record) {
                    return Err(XsecError::AmbiguousMatch {
                        target: slug,
                        candidates: vec![
                            format!("{} ({})", prev.process_name, prev.campaign_or("<none>")),
                            format!("{} ({campaign})", record.process_name),
                        ],
                    });
                }
            }
        }
        Ok(by_slug)
    }
}

/// Find a campaign tag (e.g. `Run3Summer22EE`) in a DAS path, preferring its processed-dataset part.
fn campaign_from_das_path(path: &str) -> Option<String> {
    let processed = path.split('/').filter(|part| !part.is_empty()).nth(1);
    processed
        .and_then(|processed| {
            let acquisition_era = processed.split('-').next().unwrap_or(processed);
            find_campaign(acquisition_era, processed)
        })
        .or_else(|| find_campaign(path, path))
}

/// Find a campaign tag in a McM prepid such as `HIG-RunIISummer20UL16wmLHEGSAPV-00012`.
fn campaign_from_prepid(prepid: &str) -> Option<String> {
    let parts: Vec<&str> = prepid.split('-').filter(|part| !part.is_empty()).collect();
    let middle = (parts.len() >= 3).then(|| parts[1]);
    middle
        .and_then(|part| find_campaign(part, prepid))
        .or_else(|| find_campaign(prepid, prepid))
}

/// Find the first CMS campaign tag in `text` that starts at a word boundary: a
/// `[Run]Season<yy>[UL<yy>][sub-era]` tag, or failing that a bare `UL<yy>[sub-era]` tag.
/// `context` is the full name `text` was cut from.
fn find_campaign(text: &str, context: &str) -> Option<String> {
    let word_starts = || {
        text.char_indices()
            .map(|(at, _)| at)
            .filter(|&at| at == 0 || !text.as_bytes()[at - 1].is_ascii_alphanumeric())
            .map(|at| &text[at..])
    };
    word_starts()
        .find_map(|rest| season_campaign(rest, context))
        .or_else(|| word_starts().find_map(ultra_legacy_era))
}

/// Read a season campaign such as `RunIISummer20UL16APV` from the start of `text`.
fn season_campaign(text: &str, context: &str) -> Option<String> {
    const RUNS: &[&str] = &["Phase2", "RunII", "Run3", "Run2", "RunI", ""];
    const SEASONS: &[&str] = &["Summer", "Winter", "Spring", "Autumn", "Fall"];
    const SUB_ERAS: &[&str] = &["BPix", "preVFP", "postVFP", "APV", "EE"];

    let after_season = RUNS.iter().find_map(|run| {
        let rest = strip_prefix_ignore_case(text, run)?;
        let rest = SEASONS
            .iter()
            .find_map(|season| strip_prefix_ignore_case(rest, season))?;
        strip_two_digits(rest)
    })?;
    let after_year = strip_ultra_legacy(after_season).unwrap_or(after_season);

    let sub_era_text = after_year.strip_prefix(['_', '-']).unwrap_or(after_year);
    let after_sub_era = SUB_ERAS.iter().find_map(|&era| {
        let rest = strip_prefix_ignore_case(sub_era_text, era)?;
        // `EE` must not swallow the start of a longer word.
        let longer_word = era == "EE" && rest.starts_with(['e', 'E']);
        (!longer_word).then_some(rest)
    });

    let rest = after_sub_era.unwrap_or(after_year);
    let mut campaign = text[..text.len() - rest.len()].to_string();
    // UL16 samples may name the APV (pre-VFP) era only after the data tier, as in
    // `RunIISummer20UL16MiniAODAPVv2`, or in the global tag.
    if after_sub_era.is_none()
        && campaign.to_ascii_lowercase().ends_with("ul16")
        && (names_apv(rest) || names_prevfp(context))
    {
        campaign.push_str("APV");
    }
    Some(campaign)
}

/// Read a bare Ultra-Legacy era such as `UL16_preVFP` from the start of `text`.
fn ultra_legacy_era(text: &str) -> Option<String> {
    let after_year = strip_ultra_legacy(text)?;
    let sub_era_text = after_year.strip_prefix(['_', '-']).unwrap_or(after_year);
    let rest = ["preVFP", "postVFP", "APV"]
        .iter()
        .find_map(|era| strip_prefix_ignore_case(sub_era_text, era))
        .unwrap_or(after_year);
    let ends_word = !rest.starts_with(|c: char| c.is_ascii_alphanumeric());
    ends_word.then(|| text[..text.len() - rest.len()].to_string())
}

fn strip_ultra_legacy(text: &str) -> Option<&str> {
    strip_prefix_ignore_case(text, "UL").and_then(strip_two_digits)
}

fn strip_two_digits(text: &str) -> Option<&str> {
    let (digits, rest) = text.split_at_checked(2)?;
    digits.bytes().all(|b| b.is_ascii_digit()).then_some(rest)
}

/// Whether `text` contains `APV` ending a word or followed by a version (`APVv2`).
fn names_apv(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let found = lower.match_indices("apv").any(|(at, word)| {
        let rest = &lower[at + word.len()..];
        let version = rest
            .strip_prefix('v')
            .is_some_and(|number| number.starts_with(|c: char| c.is_ascii_digit()));
        version || !rest.starts_with(|c: char| c.is_ascii_alphabetic())
    });
    found
}

/// Whether `context` contains `preVFP` as a whole word.
fn names_prevfp(context: &str) -> bool {
    context
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case("prevfp"))
}

/// Read a collision energy in TeV; bare numbers from 1000 up are taken as GeV.
fn parse_energy_tev(value: &Value) -> Option<f64> {
    let as_tev = |e: f64| (1.0..=200.0).contains(&e).then_some(e);
    let as_gev = |e: f64| (1000.0..=200_000.0).contains(&e).then_some(e / 1000.0);
    match value {
        Value::Number(n) => {
            let energy = n.as_f64()?;
            as_tev(energy).or_else(|| as_gev(energy))
        }
        Value::String(text) => {
            let text = text.trim();
            if let Some((number, unit)) = text
                .len()
                .checked_sub(3)
                .and_then(|at| text.split_at_checked(at))
            {
                if unit.eq_ignore_ascii_case("tev") {
                    return as_tev(number.trim().parse().ok()?);
                }
                if unit.eq_ignore_ascii_case("gev") {
                    return as_gev(number.trim().parse().ok()?);
                }
            }
            let energy = text.parse().ok()?;
            as_tev(energy).or_else(|| as_gev(energy))
        }
        _ => None,
    }
}

fn first_field<'a>(fields: &'a JsonObject, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|key| fields.get(*key))
}

/// First of `keys` that holds a string other than a missing-value placeholder.
fn first_text(fields: &JsonObject, keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|key| fields.get(*key)?.as_str().map(str::trim))
        .find(|text| !is_missing(text))
        .map(str::to_string)
}

fn is_missing(text: &str) -> bool {
    ["", "none", "null", "n/a", "na", "-"]
        .iter()
        .any(|word| text.eq_ignore_ascii_case(word))
}

/// Read an optional finite number; the error is the offending text.
fn optional_float(fields: &JsonObject, keys: &[&str]) -> std::result::Result<Option<f64>, String> {
    let (number, raw) = match first_field(fields, keys) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(text)) if is_missing(text.trim()) => return Ok(None),
        Some(Value::String(text)) => (text.trim().parse().ok(), text.trim().to_string()),
        Some(other) => (other.as_f64(), other.to_string()),
    };
    number.filter(|v: &f64| v.is_finite()).map(Some).ok_or(raw)
}

fn parse_xsec_pb(value: &Value) -> std::result::Result<f64, String> {
    match value {
        Value::Number(n) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or_else(|| format!("non-finite numeric value '{n}'")),
        Value::String(text) => {
            let text = text.trim();
            if is_missing(text) {
                return Err(format!("empty or missing string '{text}'"));
            }
            let (number, unit) = split_unit_suffix(text);
            let xsec: f64 = number
                .parse()
                .map_err(|_| format!("cannot parse '{text}' as float"))?;
            if !xsec.is_finite() {
                return Err(format!("non-finite cross section '{text}'"));
            }
            Ok(xsec * unit.unwrap_or(XsecUnit::Pb).to_pb_factor())
        }
        other => Err(format!("unexpected JSON type for cross_section: {other}")),
    }
}

/// Read an uncertainty as `(relative, absolute pb)`, from a number in pb or text such as `"2%"`,
/// `"+-1.5 fb"`. Zero and negative values (XSDB writes `-1`) mean the uncertainty is unknown.
fn parse_uncertainty(
    value: &Value,
    xsec_pb: f64,
) -> std::result::Result<Option<(f64, f64)>, String> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let abs_pb = n
                .as_f64()
                .filter(|v| v.is_finite())
                .ok_or_else(|| format!("non-finite uncertainty '{n}'"))?;
            Ok(if abs_pb > 0.0 {
                Some((abs_pb / xsec_pb, abs_pb))
            } else {
                None
            })
        }
        Value::String(text) => {
            let text = text.trim();
            if is_missing(text) {
                return Ok(None);
            }
            let magnitude = ["+/-", "+-", "±"]
                .iter()
                .find_map(|sign| text.strip_prefix(sign))
                .unwrap_or(text)
                .trim();
            let positive = |number: &str, kind: &str| match number.parse::<f64>() {
                Ok(v) if v.is_finite() => Ok((v > 0.0).then_some(v)),
                Ok(_) => Err(format!("non-finite {kind} '{text}'")),
                Err(_) => Err(format!("invalid {kind} '{text}'")),
            };
            if let Some(percent) = magnitude.strip_suffix('%') {
                let percent = positive(percent.trim(), "percent uncertainty")?;
                let rel = percent.map(|percent| percent * 0.01);
                return Ok(rel.map(|rel| (rel, rel * xsec_pb)));
            }
            let (number, unit) = split_unit_suffix(magnitude);
            let factor = unit.unwrap_or(XsecUnit::Pb).to_pb_factor();
            let abs_pb = positive(number, "uncertainty")?.map(|magnitude| magnitude * factor);
            Ok(abs_pb.map(|abs_pb| (abs_pb / xsec_pb, abs_pb)))
        }
        other => Err(format!("unexpected JSON type for uncertainty: {other}")),
    }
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
