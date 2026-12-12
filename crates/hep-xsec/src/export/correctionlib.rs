//! Pure-Rust `correctionlib` schema v2 (`CorrectionSet`) JSON exporter.
//!
//! Zero C/C++ dependencies and `wasm32`-compatible. Stamps cryptographic lockfile/ledger
//! digests and pack provenance directly into `CorrectionSet.description` and `Correction.description`.
//!
//! All category nodes intentionally omit `"default"` so `correctionlib` raises an explicit
//! key error on sample, era, or variation typos instead of silently falling back.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::export::json::resolve_off_node_sample;
use crate::ledger::NormLedger;
use crate::lock::{LockFile, LockedPackRef, PackRegistry};
use crate::reweight::{ReweightPlan, ReweightStatus};
use crate::unc::{TheoryUnc, TotalRule};

#[derive(Debug, Serialize)]
struct CorrectionSet {
    schema_version: u32,
    description: String,
    corrections: Vec<Correction>,
}

#[derive(Debug, Serialize)]
struct Correction {
    name: String,
    description: String,
    version: u32,
    inputs: Vec<Variable>,
    output: Variable,
    data: CategoryNode,
}

#[derive(Debug, Serialize)]
struct Variable {
    name: String,
    #[serde(rename = "type")]
    var_type: &'static str,
    description: String,
}

#[derive(Debug, Serialize)]
struct CategoryNode {
    nodetype: &'static str,
    input: String,
    content: Vec<CategoryItem>,
}

#[derive(Debug, Serialize)]
struct CategoryItem {
    key: String,
    value: ContentNode,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ContentNode {
    Category(CategoryNode),
    Real(f64),
}

fn format_packs_provenance(packs: &BTreeMap<String, LockedPackRef>) -> String {
    if packs.is_empty() {
        return "none".to_string();
    }
    packs
        .iter()
        .map(|(pack_ed, pref)| format!("{pack_ed}={}", pref.sha256))
        .collect::<Vec<_>>()
        .join(", ")
}

#[inline]
fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

/// Build a deterministic variation map (`nominal`, `<key>_up`/`<key>_down`, `total_up`/`total_down`)
/// for a single sample's central quantity (`xsec_pb` or `lumi_weight`).
///
/// Key naming rule per component:
/// - Prefer the component's explicit `correlation` tag when unique within this sample and not
///   colliding with reserved names (`nominal`, `total`).
/// - If two components in the same sample share a correlation tag, emit BOTH the combined linear
///   `<tag>_up`/`<tag>_down` variations (so uniform tag lookup across samples never hits `KeyError`)
///   AND the disambiguated per-component `<tag>_<component_name>_up`/`down` variations.
/// - Untagged components use `<component_name>` (disambiguating reserved collisions).
/// - Rejects non-signed downward uncertainties `>= 1.0` with [`XsecError::InvalidUncertainty`]
///   rather than emitting non-positive cross sections or weights.
fn build_variation_map(
    sample_name: &str,
    base_val: f64,
    signed: bool,
    unc: Option<&TheoryUnc>,
) -> Result<BTreeMap<String, f64>> {
    if !base_val.is_finite() {
        return Err(XsecError::InvalidValue {
            field: "correctionlib_value",
            value: base_val,
            reason: "must be finite",
        });
    }
    if !signed && base_val <= 0.0 {
        return Err(XsecError::ExportError(format!(
            "non-signed sample '{sample_name}' has non-positive central value {base_val}"
        )));
    }
    let base_val = normalize_zero(base_val);

    let mut vars = BTreeMap::new();
    vars.insert("nominal".to_string(), base_val);

    let Some(u) = unc else {
        return Ok(vars);
    };
    u.validate()?;
    let tot = u.total()?;

    // Count raw candidate prefixes across components in this sample to detect collisions,
    // and accumulate linear sums for any correlation tag shared by multiple components.
    let mut prefix_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut shared_tag_totals: BTreeMap<&str, (usize, f64, f64)> = BTreeMap::new();
    for (comp_name, comp) in &u.components {
        let raw_prefix = comp.correlation.as_deref().unwrap_or(comp_name.as_str());
        *prefix_counts.entry(raw_prefix).or_insert(0) += 1;
        if let Some(tag) = comp.correlation.as_deref() {
            shared_tag_totals
                .entry(tag)
                .and_modify(|(cnt, dn, up)| {
                    *cnt += 1;
                    *dn += comp.down;
                    *up += comp.up;
                })
                .or_insert((1, comp.down, comp.up));
        }
    }

    let mut used_prefixes: BTreeSet<String> =
        BTreeSet::from(["nominal".to_string(), "total".to_string()]);

    // When two or more components on the same sample share a correlation tag, emit the combined
    // linear `<tag>_up` and `<tag>_down` keys alongside the disambiguated per-component keys so
    // workflows evaluating `<tag>_up` uniformly across all samples never hit a KeyError.
    for (tag, (count, sum_dn, sum_up)) in shared_tag_totals {
        if count < 2 {
            continue;
        }
        if !signed && sum_dn >= 1.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "sample '{sample_name}' combined correlation tag '{tag}' has down uncertainty {sum_dn} (>= 1.0), which would emit a non-positive value"
            )));
        }
        let comb_up = normalize_zero(base_val * (1.0 + sum_up));
        let comb_dn = normalize_zero(base_val * (1.0 - sum_dn));
        if !comb_up.is_finite() || !comb_dn.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "correctionlib_variation",
                value: if !comb_up.is_finite() {
                    comb_up
                } else {
                    comb_dn
                },
                reason: "variation value must be finite",
            });
        }
        if !signed && (comb_up <= 0.0 || comb_dn <= 0.0) {
            return Err(XsecError::InvalidUncertainty(format!(
                "sample '{sample_name}' combined correlation tag '{tag}' produced non-positive variation (down={comb_dn}, up={comb_up})"
            )));
        }
        if !used_prefixes.contains(tag) {
            used_prefixes.insert(tag.to_string());
            vars.insert(format!("{tag}_up"), comb_up);
            vars.insert(format!("{tag}_down"), comb_dn);
        }
    }

    for (comp_name, comp) in &u.components {
        if !signed && comp.down >= 1.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "sample '{sample_name}' component '{comp_name}' has down uncertainty {} (>= 1.0), which would emit a non-positive value",
                comp.down
            )));
        }

        // Skip redundant single untagged `"total"` component when identical to `tot`
        // because `"total_up"` / `"total_down"` are always emitted below.
        if comp.correlation.is_none()
            && comp_name == "total"
            && u.components.len() == 1
            && (comp.down - tot.down).abs() <= 1e-15
            && (comp.up - tot.up).abs() <= 1e-15
            && matches!(u.total_rule, TotalRule::Given | TotalRule::Quadrature)
        {
            continue;
        }

        let candidate = match comp.correlation.as_deref() {
            Some(tag) if prefix_counts.get(tag).copied().unwrap_or(0) == 1 => tag.to_string(),
            Some(tag) => format!("{tag}_{comp_name}"),
            None => comp_name.clone(),
        };

        let mut prefix = if used_prefixes.contains(&candidate) {
            format!("component_{candidate}")
        } else {
            candidate
        };
        while used_prefixes.contains(&prefix) {
            prefix.push_str("_alt");
        }
        used_prefixes.insert(prefix.clone());

        let up_val = normalize_zero(base_val * (1.0 + comp.up));
        let dn_val = normalize_zero(base_val * (1.0 - comp.down));
        if !up_val.is_finite() || !dn_val.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "correctionlib_variation",
                value: if !up_val.is_finite() { up_val } else { dn_val },
                reason: "variation value must be finite",
            });
        }
        if !signed && (up_val <= 0.0 || dn_val <= 0.0) {
            return Err(XsecError::InvalidUncertainty(format!(
                "sample '{sample_name}' component '{comp_name}' produced non-positive variation (down={dn_val}, up={up_val})"
            )));
        }
        vars.insert(format!("{prefix}_up"), up_val);
        vars.insert(format!("{prefix}_down"), dn_val);
    }

    if !signed && tot.down >= 1.0 {
        return Err(XsecError::InvalidUncertainty(format!(
            "sample '{sample_name}' total down uncertainty {} (>= 1.0) would emit a non-positive value",
            tot.down
        )));
    }
    let tot_up = normalize_zero(base_val * (1.0 + tot.up));
    let tot_dn = normalize_zero(base_val * (1.0 - tot.down));
    if !tot_up.is_finite() || !tot_dn.is_finite() {
        return Err(XsecError::InvalidValue {
            field: "correctionlib_total_variation",
            value: if !tot_up.is_finite() { tot_up } else { tot_dn },
            reason: "total variation value must be finite",
        });
    }
    if !signed && (tot_up <= 0.0 || tot_dn <= 0.0) {
        return Err(XsecError::InvalidUncertainty(format!(
            "sample '{sample_name}' total uncertainty produced non-positive variation (down={tot_dn}, up={tot_up})"
        )));
    }
    vars.insert("total_up".to_string(), tot_up);
    vars.insert("total_down".to_string(), tot_dn);

    Ok(vars)
}

fn variations_to_category(vars: BTreeMap<String, f64>) -> CategoryNode {
    CategoryNode {
        nodetype: "category",
        input: "variation".to_string(),
        content: vars
            .into_iter()
            .map(|(k, v)| CategoryItem {
                key: k,
                value: ContentNode::Real(v),
            })
            .collect(),
    }
}

/// Export a [`LockFile`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample, variation) -> xsec_pb`.
pub fn export_correctionlib_lock(
    lock: &LockFile,
    registry: Option<&PackRegistry>,
) -> Result<String> {
    crate::ledger::verify_lock_hash(lock)?;
    if let Some(reg) = registry {
        lock.verify_lock_packs(reg)?;
    }

    if lock.payload.samples.is_empty() {
        return Err(XsecError::ExportError(
            "lockfile contains no samples to export to correctionlib".to_string(),
        ));
    }

    let mut sample_items = Vec::with_capacity(lock.payload.samples.len());
    for (name, sample) in &lock.payload.samples {
        let (xsec_pb, effective_unc) = if let Some(xs) = sample.xsec_pb {
            (xs, sample.unc.clone())
        } else if !sample.overridden {
            let Some(reg) = registry else {
                return Err(XsecError::ExportError(format!(
                    "sample '{name}' is deferred off-node; a PackRegistry is required to evaluate deferred off-node samples for correctionlib export"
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

        let vars = build_variation_map(name, xsec_pb, sample.signed, effective_unc.as_ref())?;
        sample_items.push(CategoryItem {
            key: name.clone(),
            value: ContentNode::Category(variations_to_category(vars)),
        });
    }

    let packs_str = format_packs_provenance(&lock.payload.packs);
    let set_desc = format!(
        "hep-xsec cross sections (lock_sha256={}, packs=[{}])",
        lock.lock_sha256, packs_str
    );
    let corr_desc = format!(
        "Effective cross sections in pb keyed by (sample, variation); lock_sha256={}, packs=[{}]",
        lock.lock_sha256, packs_str
    );

    let set = CorrectionSet {
        schema_version: 2,
        description: set_desc,
        corrections: vec![Correction {
            name: "xsec_pb".to_string(),
            description: corr_desc,
            version: 1,
            inputs: vec![
                Variable {
                    name: "sample".to_string(),
                    var_type: "string",
                    description: "Sample name from hep-xsec lockfile".to_string(),
                },
                Variable {
                    name: "variation".to_string(),
                    var_type: "string",
                    description: "Systematic variation ('nominal', '<tag_or_component>_up/down', 'total_up/down')".to_string(),
                },
            ],
            output: Variable {
                name: "xsec_pb".to_string(),
                var_type: "real",
                description: "Effective cross section in pb".to_string(),
            },
            data: CategoryNode {
                nodetype: "category",
                input: "sample".to_string(),
                content: sample_items,
            },
        }],
    };

    Ok(serde_json::to_string_pretty(&set)?)
}

/// Export a [`NormLedger`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample, era, variation) -> lumi_weight`.
pub fn export_correctionlib_ledger(ledger: &NormLedger) -> Result<String> {
    ledger.verify_hash()?;
    if ledger.payload.samples.is_empty() {
        return Err(XsecError::ExportError(
            "normalization ledger contains no samples to export to correctionlib".to_string(),
        ));
    }

    let mut by_sample: BTreeMap<String, BTreeMap<String, BTreeMap<String, f64>>> = BTreeMap::new();
    for (name, sample) in &ledger.payload.samples {
        let era_key = sample
            .era
            .as_deref()
            .or(sample.campaign.as_deref())
            .unwrap_or("default")
            .to_string();
        let is_signed = sample.signed || sample.lumi_weight.is_signed();
        let vars = build_variation_map(
            name,
            sample.lumi_weight.weight(),
            is_signed,
            sample.unc.as_ref(),
        )?;
        by_sample
            .entry(name.clone())
            .or_default()
            .insert(era_key, vars);
    }

    let sample_items: Vec<CategoryItem> = by_sample
        .into_iter()
        .map(|(sample_name, era_map)| {
            let era_items: Vec<CategoryItem> = era_map
                .into_iter()
                .map(|(era_key, vars)| CategoryItem {
                    key: era_key,
                    value: ContentNode::Category(variations_to_category(vars)),
                })
                .collect();
            CategoryItem {
                key: sample_name,
                value: ContentNode::Category(CategoryNode {
                    nodetype: "category",
                    input: "era".to_string(),
                    content: era_items,
                }),
            }
        })
        .collect();

    let packs_str = format_packs_provenance(&ledger.payload.packs);
    let set_desc = format!(
        "hep-xsec normalization ledger weights (ledger_sha256={}, lock_sha256={}, packs=[{}])",
        ledger.ledger_sha256, ledger.payload.lock_sha256, packs_str
    );
    let corr_desc = format!(
        "Per-event luminosity weights keyed by (sample, era, variation); ledger_sha256={}, lock_sha256={}, packs=[{}]",
        ledger.ledger_sha256, ledger.payload.lock_sha256, packs_str
    );

    let set = CorrectionSet {
        schema_version: 2,
        description: set_desc,
        corrections: vec![Correction {
            name: "lumi_weight".to_string(),
            description: corr_desc,
            version: 1,
            inputs: vec![
                Variable {
                    name: "sample".to_string(),
                    var_type: "string",
                    description: "Sample name from hep-xsec normalization ledger".to_string(),
                },
                Variable {
                    name: "era".to_string(),
                    var_type: "string",
                    description: "Data-taking era or campaign label".to_string(),
                },
                Variable {
                    name: "variation".to_string(),
                    var_type: "string",
                    description: "Systematic variation ('nominal', '<tag_or_component>_up/down', 'total_up/down')".to_string(),
                },
            ],
            output: Variable {
                name: "lumi_weight".to_string(),
                var_type: "real",
                description: "Per-event luminosity weight (sigma_eff * L / sum_gen_weights)"
                    .to_string(),
            },
            data: CategoryNode {
                nodetype: "category",
                input: "sample".to_string(),
                content: sample_items,
            },
        }],
    };

    Ok(serde_json::to_string_pretty(&set)?)
}

/// Export a [`ReweightPlan`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample) -> scale_factor`. Refuses with [`XsecError::ReweightBlocked`] when
/// `plan.any_must_reskim` is true unless `allow_partial` is set.
pub fn export_correctionlib_reweight(plan: &ReweightPlan, allow_partial: bool) -> Result<String> {
    plan.verify_hash()?;
    let mut blocked_set: BTreeSet<String> = plan.payload.blocked_samples.iter().cloned().collect();
    for (name, entry) in &plan.payload.entries {
        if entry.must_reskim || entry.status == ReweightStatus::MustReskim {
            blocked_set.insert(name.clone());
        }
    }
    let blocked: Vec<String> = blocked_set.into_iter().collect();
    let has_blocked = plan.payload.any_must_reskim || !blocked.is_empty();

    if has_blocked && !allow_partial {
        return Err(XsecError::ReweightBlocked {
            count: blocked.len().max(usize::from(plan.payload.any_must_reskim)),
            samples: blocked,
        });
    }

    let mut exportable: BTreeMap<String, f64> = BTreeMap::new();
    for (name, entry) in &plan.payload.entries {
        if entry.must_reskim || entry.status == ReweightStatus::MustReskim {
            continue;
        }
        let sf = entry.scale_factor.ok_or_else(|| {
            XsecError::ExportError(format!(
                "non-blocked reweight entry '{name}' is missing scale_factor"
            ))
        })?;
        if !sf.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "scale_factor",
                value: sf,
                reason: "must be finite",
            });
        }
        exportable.insert(name.clone(), normalize_zero(sf));
    }

    if exportable.is_empty() {
        return Err(XsecError::ExportError(
            "reweight plan contains zero exportable non-blocked entries".to_string(),
        ));
    }

    let items: Vec<CategoryItem> = exportable
        .into_iter()
        .map(|(k, sf)| CategoryItem {
            key: k,
            value: ContentNode::Real(sf),
        })
        .collect();

    let partial_note = if has_blocked {
        format!(
            " [PARTIAL: {} blocked sample(s) omitted: {}]",
            blocked.len(),
            blocked.join(", ")
        )
    } else {
        String::new()
    };

    let set_desc = format!(
        "hep-xsec reweight scale factors ({} -> {}){partial_note}",
        plan.payload.old_sha256, plan.payload.new_sha256
    );
    let corr_desc = format!(
        "Multiplicative reweighting scale factor (new / old) keyed by sample; {} -> {}{partial_note}",
        plan.payload.old_sha256, plan.payload.new_sha256
    );

    let set = CorrectionSet {
        schema_version: 2,
        description: set_desc,
        corrections: vec![Correction {
            name: "reweight_scale".to_string(),
            description: corr_desc,
            version: 1,
            inputs: vec![Variable {
                name: "sample".to_string(),
                var_type: "string",
                description: "Sample name from hep-xsec reweight plan".to_string(),
            }],
            output: Variable {
                name: "scale_factor".to_string(),
                var_type: "real",
                description: "Multiplicative reweight factor (new / old)".to_string(),
            },
            data: CategoryNode {
                nodetype: "category",
                input: "sample".to_string(),
                content: items,
            },
        }],
    };

    Ok(serde_json::to_string_pretty(&set)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{LedgerSample, LumiWeight, NormLedgerPayload};
    use crate::lock::{LockPayload, LockedSample};
    use crate::reweight::{ReskimReason, ReweightEntry, ReweightKind};
    use crate::unc::UncComponent;
    use serde_json::Value;

    fn sample_unc_with_components() -> TheoryUnc {
        let mut comps = BTreeMap::new();
        comps.insert(
            "scale".to_string(),
            UncComponent::new(0.035, 0.025, Some("top_ttbar_scale".into())).unwrap(),
        );
        comps.insert(
            "pdf_alphas".to_string(),
            UncComponent::new(0.023, 0.023, Some("pdf4lhc21".into())).unwrap(),
        );
        TheoryUnc::new(TotalRule::Quadrature, None, comps).unwrap()
    }

    fn make_synthetic_lock() -> LockFile {
        let mut samples = BTreeMap::new();
        samples.insert(
            "TT_22EE".to_string(),
            LockedSample {
                name: "TT_22EE".into(),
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
                unc: Some(sample_unc_with_components()),
                overridden: false,
                override_reason: None,
                refs: vec!["Czakon:2013goa".into()],
            },
        );
        let mut packs = BTreeMap::new();
        packs.insert(
            "lhc-top@2026.12".to_string(),
            LockedPackRef::new("CC-BY-4.0", "a".repeat(64)),
        );
        LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".into(),
            packs,
            samples,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn export_correctionlib_lock_emits_valid_v2_schema_and_provenance() {
        let lock = make_synthetic_lock();
        let json_str = export_correctionlib_lock(&lock, None).unwrap();
        let v: Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(v["schema_version"], 2);
        let desc = v["description"].as_str().unwrap();
        assert!(desc.contains(&lock.lock_sha256));
        assert!(desc.contains(&format!("lhc-top@2026.12={}", "a".repeat(64))));

        let corr = &v["corrections"][0];
        assert_eq!(corr["name"], "xsec_pb");
        assert_eq!(corr["version"], 1);
        assert!(corr["description"]
            .as_str()
            .unwrap()
            .contains(&lock.lock_sha256));
        assert_eq!(corr["inputs"][0]["name"], "sample");
        assert_eq!(corr["inputs"][0]["type"], "string");
        assert_eq!(corr["inputs"][1]["name"], "variation");
        assert_eq!(corr["inputs"][1]["type"], "string");
        assert_eq!(corr["output"]["name"], "xsec_pb");
        assert_eq!(corr["output"]["type"], "real");

        // No silent default fallback anywhere!
        assert!(corr["data"].get("default").is_none());
        let sample_entry = &corr["data"]["content"][0];
        assert_eq!(sample_entry["key"], "TT_22EE");
        assert!(sample_entry["value"].get("default").is_none());

        let vars: BTreeMap<String, f64> = sample_entry["value"]["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                (
                    item["key"].as_str().unwrap().to_string(),
                    item["value"].as_f64().unwrap(),
                )
            })
            .collect();

        assert!((vars["nominal"] - 923.6).abs() < 1e-12);
        assert!((vars["top_ttbar_scale_up"] - 923.6 * 1.025).abs() < 1e-9);
        assert!((vars["top_ttbar_scale_down"] - 923.6 * 0.965).abs() < 1e-9);
        assert!((vars["pdf4lhc21_up"] - 923.6 * 1.023).abs() < 1e-9);
        assert!((vars["pdf4lhc21_down"] - 923.6 * 0.977).abs() < 1e-9);
        let tot = sample_unc_with_components().total().unwrap();
        assert!((vars["total_up"] - 923.6 * (1.0 + tot.up)).abs() < 1e-9);
        assert!((vars["total_down"] - 923.6 * (1.0 - tot.down)).abs() < 1e-9);
    }

    #[test]
    fn export_correctionlib_lock_rejects_down_ge_1_and_disambiguates_shared_tag() {
        let mut bad_comps = BTreeMap::new();
        bad_comps.insert(
            "scale".to_string(),
            UncComponent::new(1.05, 0.10, None).unwrap(),
        );
        let mut lock = make_synthetic_lock();
        lock.payload.samples.get_mut("TT_22EE").unwrap().unc =
            Some(TheoryUnc::new(TotalRule::Quadrature, None, bad_comps).unwrap());
        let lock = LockFile::from_payload(lock.payload).unwrap();
        let err = export_correctionlib_lock(&lock, None).unwrap_err();
        assert!(matches!(err, XsecError::InvalidUncertainty(_)));

        // Two components sharing a tag in the same sample disambiguate cleanly AND emit
        // the combined linear `<tag>_up`/`<tag>_down` keys for uniform cross-sample lookup.
        let mut shared = BTreeMap::new();
        shared.insert(
            "scale_a".to_string(),
            UncComponent::new(0.05, 0.04, Some("shared".into())).unwrap(),
        );
        shared.insert(
            "scale_b".to_string(),
            UncComponent::new(0.02, 0.03, Some("shared".into())).unwrap(),
        );
        let mut lock = make_synthetic_lock();
        lock.payload.samples.get_mut("TT_22EE").unwrap().unc =
            Some(TheoryUnc::new(TotalRule::Quadrature, None, shared).unwrap());
        let lock = LockFile::from_payload(lock.payload).unwrap();
        let json_str = export_correctionlib_lock(&lock, None).unwrap();
        let v: Value = serde_json::from_str(&json_str).unwrap();
        let vars: BTreeMap<String, f64> = v["corrections"][0]["data"]["content"][0]["value"]
            ["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                (
                    item["key"].as_str().unwrap().to_string(),
                    item["value"].as_f64().unwrap(),
                )
            })
            .collect();
        assert!(vars.contains_key("shared_scale_a_up"));
        assert!(vars.contains_key("shared_scale_b_up"));
        assert!((vars["shared_up"] - 923.6 * 1.07).abs() < 1e-9);
        assert!((vars["shared_down"] - 923.6 * 0.93).abs() < 1e-9);
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn export_correctionlib_lock_handles_off_node_resolution_and_missing_registry() {
        let reg = crate::bundled_registry().unwrap();
        let manifest = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggF_off"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.045 }
"#,
        )
        .unwrap();
        let res = crate::build_lock(&manifest, &reg, crate::LockOptions::default()).unwrap();

        let err = export_correctionlib_lock(&res.lock, None).unwrap_err();
        assert!(matches!(err, XsecError::ExportError(_)));

        let ok = export_correctionlib_lock(&res.lock, Some(&reg)).unwrap();
        let v: Value = serde_json::from_str(&ok).unwrap();
        let content = v["corrections"][0]["data"]["content"][0]["value"]["content"]
            .as_array()
            .unwrap();
        let nom = content.iter().find(|c| c["key"] == "nominal").unwrap()["value"]
            .as_f64()
            .unwrap();
        assert!((nom - 52.20).abs() < 0.01);
    }

    #[test]
    fn export_correctionlib_ledger_emits_sample_era_variation_tree() {
        let mut samples = BTreeMap::new();
        samples.insert(
            "TT_22EE".to_string(),
            LedgerSample {
                name: "TT_22EE".into(),
                dataset: None,
                era: Some("2022EE".into()),
                campaign: Some("Summer22EE".into()),
                sqrt_s_gev: 13600,
                process: None,
                params: BTreeMap::new(),
                xsec_pb: 923.6,
                lumi_inv_pb: 26670.0,
                sum_gen_weights: 1_000_000.0,
                n_events_raw: 1_500_000,
                f_neg: Some(0.16),
                n_eff: Some(900_000.0),
                lumi_weight: LumiWeight::new(923.6 * 26670.0 / 1_000_000.0).unwrap(),
                expected_yield: 923.6 * 26670.0,
                signed: false,
                signed_norm_policy: None,
                unc: Some(sample_unc_with_components()),
                total_yield_shift: None,
                component_yield_shifts: BTreeMap::new(),
                refs: vec!["Czakon:2013goa".into()],
            },
        );
        let ledger = NormLedger::from_payload(NormLedgerPayload {
            schema: "xsec-ledger/0".into(),
            lock_sha256: "c".repeat(64),
            packs: BTreeMap::new(),
            eras_inv_pb: BTreeMap::from([("2022EE".into(), 26670.0)]),
            samples,
            total_expected_yield: 923.6 * 26670.0,
            correlated_yield_shifts: BTreeMap::new(),
            total_correlated_yield_shift: None,
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let out = export_correctionlib_ledger(&ledger).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema_version"], 2);
        assert!(v["description"]
            .as_str()
            .unwrap()
            .contains(&ledger.ledger_sha256));
        assert!(v["description"].as_str().unwrap().contains(&"c".repeat(64)));
        let corr = &v["corrections"][0];
        assert_eq!(corr["name"], "lumi_weight");
        assert_eq!(corr["inputs"].as_array().unwrap().len(), 3);
        assert_eq!(corr["inputs"][1]["name"], "era");
        let era_node = &corr["data"]["content"][0]["value"];
        assert_eq!(era_node["input"], "era");
        assert_eq!(era_node["content"][0]["key"], "2022EE");
        let w = 923.6 * 26670.0 / 1_000_000.0;
        let nom = era_node["content"][0]["value"]["content"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["key"] == "nominal")
            .unwrap()["value"]
            .as_f64()
            .unwrap();
        assert!((nom - w).abs() < 1e-12);
    }

    #[test]
    fn export_correctionlib_reweight_enforces_must_reskim_guard() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "A_safe".to_string(),
            ReweightEntry {
                name: "A_safe".into(),
                status: ReweightStatus::Safe,
                old_value: Some(100.0),
                new_value: Some(105.0),
                scale_factor: Some(1.05),
                must_reskim: false,
                reasons: Vec::new(),
                old_refs: Vec::new(),
                new_refs: Vec::new(),
                notes: Vec::new(),
                acknowledged: Vec::new(),
                derivation: None,
            },
        );
        entries.insert(
            "B_blocked".to_string(),
            ReweightEntry {
                name: "B_blocked".into(),
                status: ReweightStatus::MustReskim,
                old_value: Some(50.0),
                new_value: Some(52.0),
                scale_factor: None,
                must_reskim: true,
                reasons: vec![ReskimReason::EnergyChanged {
                    old_sqrt_s_gev: 13000,
                    new_sqrt_s_gev: 13600,
                }],
                old_refs: Vec::new(),
                new_refs: Vec::new(),
                notes: Vec::new(),
                acknowledged: Vec::new(),
                derivation: None,
            },
        );

        let plan = ReweightPlan::from_payload(crate::reweight::ReweightPayload {
            schema: "xsec-reweight/0".into(),
            kind: ReweightKind::LockXsec,
            old_sha256: "1".repeat(64),
            new_sha256: "2".repeat(64),
            entries,
            any_must_reskim: true,
            blocked_samples: vec!["B_blocked".into()],
            acknowledged: Vec::new(),
        })
        .unwrap();

        // Hard refusal by default!
        let err = export_correctionlib_reweight(&plan, false).unwrap_err();
        match err {
            XsecError::ReweightBlocked { count, samples } => {
                assert_eq!(count, 1);
                assert_eq!(samples, vec!["B_blocked".to_string()]);
            }
            other => panic!("expected ReweightBlocked, got {other:?}"),
        }

        // Explicit allow_partial exports only the safe entry.
        let ok = export_correctionlib_reweight(&plan, true).unwrap();
        let v: Value = serde_json::from_str(&ok).unwrap();
        assert_eq!(v["schema_version"], 2);
        assert_eq!(v["corrections"][0]["name"], "reweight_scale");
        assert!(v["description"].as_str().unwrap().contains(&"1".repeat(64)));
        assert!(v["description"].as_str().unwrap().contains(&"2".repeat(64)));
        let items = v["corrections"][0]["data"]["content"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["key"], "A_safe");
        assert!((items[0]["value"].as_f64().unwrap() - 1.05).abs() < 1e-12);

        // Zero exportable entries fails cleanly.
        let mut all_blocked_payload = plan.payload.clone();
        all_blocked_payload.entries.remove("A_safe");
        let all_blocked = ReweightPlan::from_payload(all_blocked_payload).unwrap();
        let err_empty = export_correctionlib_reweight(&all_blocked, true).unwrap_err();
        assert!(matches!(err_empty, XsecError::ExportError(_)));
    }
}
