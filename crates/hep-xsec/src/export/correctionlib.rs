//! Pure-Rust `correctionlib` schema v2 (`CorrectionSet`) JSON exporter.
//!
//! Zero C/C++ dependencies and `wasm32`-compatible. Stamps cryptographic lockfile/ledger/reweight
//! digests and pack provenance directly into `CorrectionSet.description` and `Correction.description`
//! using Rich-safe parentheses `(...)` (no square brackets `[...]`).
//!
//! Variation keys are unified and non-ragged across all samples using the exact same
//! [`crate::unc::effective_nuisance_components`] and [`crate::unc::nuisance_name_from_correlation_key`]
//! naming model as Combine/`pyhf`, so every sample carries the exact same set of variation keys
//! (`nominal`, `total_up`, `total_down`, and `<nuis>_up`/`<nuis>_down` for the global union of
//! nuisances, filled with nominal / `1.0` when a nuisance does not apply to that sample).
//!
//! All category nodes intentionally omit `"default"` so `correctionlib` raises an explicit
//! key error on sample or variation typos instead of silently falling back.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::export::json::resolve_off_node_sample;
use crate::ledger::NormLedger;
use crate::lock::{LockFile, LockedPackRef, PackRegistry};
use crate::reweight::{ReweightKind, ReweightPlan, ReweightStatus};
use crate::unc::{
    effective_nuisance_components, nuisance_name_from_correlation_key, sanitize_nuisance_token,
    TheoryUnc,
};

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

fn sample_nuisance_name(sample: &str, comp: &str) -> String {
    format!(
        "xsec_{}_{}",
        sanitize_nuisance_token(sample),
        sanitize_nuisance_token(comp)
    )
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
    corr_key: Option<&str>,
    tag_to_name: &mut BTreeMap<String, String>,
    used_names: &mut BTreeSet<String>,
) -> String {
    if let Some(key) = corr_key {
        if let Some(existing) = tag_to_name.get(key) {
            return existing.clone();
        }
        let assigned = allocate_unique_name(base_name, used_names);
        tag_to_name.insert(key.to_string(), assigned.clone());
        assigned
    } else {
        allocate_unique_name(base_name, used_names)
    }
}

struct SampleVariationInput<'a> {
    name: &'a str,
    process: Option<&'a str>,
    nominal: f64,
    signed: bool,
    unc: Option<&'a TheoryUnc>,
}

struct PreparedVariationMaps {
    /// Absolute shifted values per sample (`nominal`, `<nuis>_up/down`, `total_up/down`).
    abs_maps: BTreeMap<String, BTreeMap<String, f64>>,
    /// Multiplicative ratio-to-nominal values per sample (`1.0` for nominal and non-applicable variations),
    /// present when all samples have non-zero nominal values.
    ratio_maps: Option<BTreeMap<String, BTreeMap<String, f64>>>,
}

fn compute_shifted_pair(
    sample_name: &str,
    label: &str,
    nominal: f64,
    signed: bool,
    dn_rel: f64,
    up_rel: f64,
) -> Result<(f64, f64)> {
    if !signed && dn_rel >= 1.0 {
        return Err(XsecError::InvalidUncertainty(format!(
            "sample '{sample_name}' {label} has down uncertainty {dn_rel} (>= 1.0), which would emit a non-positive value"
        )));
    }
    let up_val = normalize_zero(nominal * (1.0 + up_rel));
    let dn_val = normalize_zero(nominal * (1.0 - dn_rel));
    if !up_val.is_finite() || !dn_val.is_finite() {
        return Err(XsecError::InvalidValue {
            field: "correctionlib_variation",
            value: if !up_val.is_finite() { up_val } else { dn_val },
            reason: "variation value must be finite",
        });
    }
    if !signed && (up_val <= 0.0 || dn_val <= 0.0) {
        return Err(XsecError::InvalidUncertainty(format!(
            "sample '{sample_name}' {label} produced non-positive variation (down={dn_val}, up={up_val})"
        )));
    }
    Ok((dn_val, up_val))
}

/// Build uniform, non-ragged variation maps across all samples using the exact same nuisance
/// decomposition and naming model as Combine/`pyhf`.
fn build_uniform_variation_maps(
    samples: &[SampleVariationInput<'_>],
) -> Result<PreparedVariationMaps> {
    let mut tag_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut used_names: BTreeSet<String> =
        BTreeSet::from(["nominal".to_string(), "total".to_string()]);
    let mut global_nuisances: BTreeSet<String> = BTreeSet::new();

    struct SampleEffects {
        name: String,
        nominal: f64,
        signed: bool,
        tot_dn: f64,
        tot_up: f64,
        nuis_rels: BTreeMap<String, (f64, f64)>,
    }

    let mut per_sample: Vec<SampleEffects> = Vec::with_capacity(samples.len());
    let mut all_nonzero_nominal = true;

    for s in samples {
        if !s.nominal.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "correctionlib_value",
                value: s.nominal,
                reason: "must be finite",
            });
        }
        if !s.signed && s.nominal <= 0.0 {
            return Err(XsecError::ExportError(format!(
                "non-signed sample '{}' has non-positive central value {}",
                s.name, s.nominal
            )));
        }
        let nominal = normalize_zero(s.nominal);
        if nominal == 0.0 {
            all_nonzero_nominal = false;
        }

        let mut nuis_rels: BTreeMap<String, (f64, f64)> = BTreeMap::new();
        let (tot_dn, tot_up) = if let Some(u) = s.unc {
            u.validate()?;
            let tot = u.total()?;
            if !s.signed && tot.down >= 1.0 {
                return Err(XsecError::InvalidUncertainty(format!(
                    "sample '{}' total down uncertainty {} (>= 1.0) would emit a non-positive value",
                    s.name, tot.down
                )));
            }

            let effs = effective_nuisance_components(s.process, u)?;
            for eff in effs {
                if eff.down_rel == 0.0 && eff.up_rel == 0.0 {
                    continue;
                }
                if !s.signed && eff.down_rel >= 1.0 {
                    return Err(XsecError::InvalidUncertainty(format!(
                        "sample '{}' component '{}' has down uncertainty {} (>= 1.0), which would emit a non-positive value",
                        s.name, eff.component_name, eff.down_rel
                    )));
                }
                let (base_name, corr_key) = match eff.correlation_key {
                    Some(key) => (nuisance_name_from_correlation_key(&key), Some(key)),
                    None => (sample_nuisance_name(s.name, &eff.component_name), None),
                };
                let nuis_name = allocate_nuisance_name(
                    base_name,
                    corr_key.as_deref(),
                    &mut tag_to_name,
                    &mut used_names,
                );
                global_nuisances.insert(nuis_name.clone());
                nuis_rels
                    .entry(nuis_name)
                    .and_modify(|(d, u)| {
                        *d += eff.down_rel;
                        *u += eff.up_rel;
                    })
                    .or_insert((eff.down_rel, eff.up_rel));
            }
            (tot.down, tot.up)
        } else {
            (0.0, 0.0)
        };

        per_sample.push(SampleEffects {
            name: s.name.to_string(),
            nominal,
            signed: s.signed,
            tot_dn,
            tot_up,
            nuis_rels,
        });
    }

    let mut abs_maps = BTreeMap::new();
    let mut ratio_maps = all_nonzero_nominal.then(BTreeMap::new);

    for se in per_sample {
        let mut abs_vars = BTreeMap::new();
        let mut ratio_vars = BTreeMap::new();

        abs_vars.insert("nominal".to_string(), se.nominal);
        ratio_vars.insert("nominal".to_string(), 1.0);

        let (tot_dn_val, tot_up_val) = compute_shifted_pair(
            &se.name,
            "total uncertainty",
            se.nominal,
            se.signed,
            se.tot_dn,
            se.tot_up,
        )?;
        abs_vars.insert("total_down".to_string(), tot_dn_val);
        abs_vars.insert("total_up".to_string(), tot_up_val);
        ratio_vars.insert("total_down".to_string(), normalize_zero(1.0 - se.tot_dn));
        ratio_vars.insert("total_up".to_string(), normalize_zero(1.0 + se.tot_up));

        for nuis in &global_nuisances {
            let (dn_val, up_val, r_dn, r_up) =
                if let Some(&(dn_rel, up_rel)) = se.nuis_rels.get(nuis) {
                    let (dv, uv) = compute_shifted_pair(
                        &se.name,
                        &format!("nuisance '{nuis}'"),
                        se.nominal,
                        se.signed,
                        dn_rel,
                        up_rel,
                    )?;
                    (
                        dv,
                        uv,
                        normalize_zero(1.0 - dn_rel),
                        normalize_zero(1.0 + up_rel),
                    )
                } else {
                    (se.nominal, se.nominal, 1.0, 1.0)
                };
            abs_vars.insert(format!("{nuis}_down"), dn_val);
            abs_vars.insert(format!("{nuis}_up"), up_val);
            ratio_vars.insert(format!("{nuis}_down"), r_dn);
            ratio_vars.insert(format!("{nuis}_up"), r_up);
        }

        abs_maps.insert(se.name.clone(), abs_vars);
        if let Some(rm) = &mut ratio_maps {
            rm.insert(se.name, ratio_vars);
        }
    }

    Ok(PreparedVariationMaps {
        abs_maps,
        ratio_maps,
    })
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

fn maps_to_sample_items(maps: BTreeMap<String, BTreeMap<String, f64>>) -> Vec<CategoryItem> {
    maps.into_iter()
        .map(|(name, vars)| CategoryItem {
            key: name,
            value: ContentNode::Category(variations_to_category(vars)),
        })
        .collect()
}

/// Export a [`LockFile`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// providing uniform `(sample, variation) -> xsec_pb` (absolute shifted cross section in pb)
/// and `(sample, variation) -> xsec_ratio` (ratio to nominal, when all samples are non-zero).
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

    struct OwnedVariationSample {
        name: String,
        process: Option<String>,
        nominal: f64,
        signed: bool,
        unc: Option<TheoryUnc>,
    }

    let mut owned: Vec<OwnedVariationSample> = Vec::with_capacity(lock.payload.samples.len());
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

        owned.push(OwnedVariationSample {
            name: name.clone(),
            process: sample.process.clone(),
            nominal: xsec_pb,
            signed: sample.signed,
            unc: effective_unc,
        });
    }

    let inputs: Vec<SampleVariationInput<'_>> = owned
        .iter()
        .map(|s| SampleVariationInput {
            name: s.name.as_str(),
            process: s.process.as_deref(),
            nominal: s.nominal,
            signed: s.signed,
            unc: s.unc.as_ref(),
        })
        .collect();

    let prepared = build_uniform_variation_maps(&inputs)?;
    let packs_str = format_packs_provenance(&lock.payload.packs);
    let ver = env!("CARGO_PKG_VERSION");

    let set_desc = format!(
        "hep-xsec v{ver} cross sections (lock_sha256={}, packs=({packs_str})). Values in xsec_pb are absolute shifted cross sections in pb (xsec_ratio gives multiplicative ratios to nominal). Do not stack total_up/total_down with individual nuisance components. Signed samples preserve sign via nominal * (1 + up) and nominal * (1 - down).",
        lock.lock_sha256
    );
    let corr_desc = format!(
        "Absolute shifted effective cross sections in pb keyed by (sample, variation); uniform non-ragged variation keys matching Combine nuisance names (do not stack total_up/total_down with individual nuisances; signed samples scale as nominal * (1 + up / 1 - down)); hep-xsec v{ver}, lock_sha256={}, packs=({packs_str})",
        lock.lock_sha256
    );

    let variation_var_desc = "Uniform systematic variation ('nominal', '<nuis>_up/down', 'total_up/down'; non-applicable nuisances evaluate to nominal)";

    let mut corrections = vec![Correction {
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
                description: variation_var_desc.to_string(),
            },
        ],
        output: Variable {
            name: "xsec_pb".to_string(),
            var_type: "real",
            description: "Absolute shifted effective cross section in pb".to_string(),
        },
        data: CategoryNode {
            nodetype: "category",
            input: "sample".to_string(),
            content: maps_to_sample_items(prepared.abs_maps),
        },
    }];

    if let Some(ratio_maps) = prepared.ratio_maps {
        let ratio_desc = format!(
            "Multiplicative cross-section variation ratio (shifted_xsec / nominal_xsec) keyed by (sample, variation); evaluates to 1.0 for nominal and non-applicable nuisances (do not stack total_up/total_down with individual nuisances); hep-xsec v{ver}, lock_sha256={}, packs=({packs_str})",
            lock.lock_sha256
        );
        corrections.push(Correction {
            name: "xsec_ratio".to_string(),
            description: ratio_desc,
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
                    description: "Uniform systematic variation ('nominal', '<nuis>_up/down', 'total_up/down'; non-applicable nuisances evaluate to 1.0)".to_string(),
                },
            ],
            output: Variable {
                name: "xsec_ratio".to_string(),
                var_type: "real",
                description: "Multiplicative ratio to nominal cross section".to_string(),
            },
            data: CategoryNode {
                nodetype: "category",
                input: "sample".to_string(),
                content: maps_to_sample_items(ratio_maps),
            },
        });
    }

    let set = CorrectionSet {
        schema_version: 2,
        description: set_desc,
        corrections,
    };

    Ok(serde_json::to_string_pretty(&set)?)
}

/// Export a [`NormLedger`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// providing:
/// - `lumi_weight`: `(sample, variation) -> lumi_weight` (absolute shifted weight)
/// - `lumi_weight_ratio`: `(sample, variation) -> shifted_weight / nominal_weight` (when all nominal weights are non-zero)
/// - `sum_gen_weights`: `(sample) -> sum_gen_weights` (pinned MC weight sum for consumer assertions)
/// - `n_events_raw`: `(sample) -> n_events_raw` (pinned raw MC event count for consumer assertions)
/// - `mc_stat_rel` (optional 5th correction): `(sample) -> mc_stat_rel`, emitted when every sample
///   in the ledger carries `mc_stat_rel` (derived from `sum_gen_weights_sq`)
pub fn export_correctionlib_ledger(ledger: &NormLedger) -> Result<String> {
    ledger.verify_hash()?;
    if ledger.payload.samples.is_empty() {
        return Err(XsecError::ExportError(
            "normalization ledger contains no samples to export to correctionlib".to_string(),
        ));
    }

    let inputs: Vec<SampleVariationInput<'_>> = ledger
        .payload
        .samples
        .iter()
        .map(|(name, sample)| SampleVariationInput {
            name: name.as_str(),
            process: sample.process.as_deref(),
            nominal: sample.lumi_weight.weight(),
            signed: sample.signed || sample.lumi_weight.is_signed(),
            unc: sample.unc.as_ref(),
        })
        .collect();

    let prepared = build_uniform_variation_maps(&inputs)?;
    let packs_str = format_packs_provenance(&ledger.payload.packs);
    let ver = env!("CARGO_PKG_VERSION");

    let sumw_items: Vec<CategoryItem> = ledger
        .payload
        .samples
        .iter()
        .map(|(name, sample)| {
            if !sample.sum_gen_weights.is_finite() {
                return Err(XsecError::InvalidValue {
                    field: "sum_gen_weights",
                    value: sample.sum_gen_weights,
                    reason: "must be finite",
                });
            }
            Ok(CategoryItem {
                key: name.clone(),
                value: ContentNode::Real(normalize_zero(sample.sum_gen_weights)),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let nraw_items: Vec<CategoryItem> = ledger
        .payload
        .samples
        .iter()
        .map(|(name, sample)| CategoryItem {
            key: name.clone(),
            value: ContentNode::Real(sample.n_events_raw as f64),
        })
        .collect();

    let all_have_mc_stat_rel = ledger
        .payload
        .samples
        .values()
        .all(|sample| sample.mc_stat_rel.is_some());
    let mc_stat_rel_items: Option<Vec<CategoryItem>> = if all_have_mc_stat_rel {
        Some(
            ledger
                .payload
                .samples
                .iter()
                .map(|(name, sample)| {
                    let v = sample.mc_stat_rel.expect("checked all_have_mc_stat_rel");
                    if !v.is_finite() || v < 0.0 {
                        return Err(XsecError::InvalidValue {
                            field: "mc_stat_rel",
                            value: v,
                            reason: "must be finite and >= 0",
                        });
                    }
                    Ok(CategoryItem {
                        key: name.clone(),
                        value: ContentNode::Real(normalize_zero(v)),
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        )
    } else {
        None
    };

    let mc_stat_note = if mc_stat_rel_items.is_some() {
        ", and mc_stat_rel exposes pinned relative MC statistical uncertainties"
    } else {
        ""
    };
    let set_desc = format!(
        "hep-xsec v{ver} normalization ledger weights (ledger_sha256={}, lock_sha256={}, packs=({packs_str})). Values in lumi_weight are absolute shifted per-event weights (lumi_weight_ratio gives multiplicative ratios to nominal); sum_gen_weights and n_events_raw expose pinned MC statistics for processor assertions{mc_stat_note}. Do not stack total_up/total_down with individual nuisance components. Signed samples preserve sign via nominal * (1 + up) and nominal * (1 - down).",
        ledger.ledger_sha256, ledger.payload.lock_sha256
    );
    let corr_desc = format!(
        "Absolute shifted per-event luminosity weights (sigma_eff * L / sum_gen_weights) keyed by (sample, variation); uniform non-ragged variation keys matching Combine nuisance names (do not stack total_up/total_down with individual nuisances; signed samples scale as nominal * (1 + up / 1 - down)); hep-xsec v{ver}, ledger_sha256={}, lock_sha256={}, packs=({packs_str})",
        ledger.ledger_sha256, ledger.payload.lock_sha256
    );

    let mut corrections = vec![Correction {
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
                name: "variation".to_string(),
                var_type: "string",
                description: "Uniform systematic variation ('nominal', '<nuis>_up/down', 'total_up/down'; non-applicable nuisances evaluate to nominal)".to_string(),
            },
        ],
        output: Variable {
            name: "lumi_weight".to_string(),
            var_type: "real",
            description: "Absolute shifted per-event luminosity weight (sigma_eff * L / sum_gen_weights)"
                .to_string(),
        },
        data: CategoryNode {
            nodetype: "category",
            input: "sample".to_string(),
            content: maps_to_sample_items(prepared.abs_maps),
        },
    }];

    if let Some(ratio_maps) = prepared.ratio_maps {
        let ratio_desc = format!(
            "Multiplicative luminosity-weight variation ratio (shifted_weight / nominal_weight) keyed by (sample, variation); evaluates to 1.0 for nominal and non-applicable nuisances (do not stack total_up/total_down with individual nuisances); hep-xsec v{ver}, ledger_sha256={}, lock_sha256={}, packs=({packs_str})",
            ledger.ledger_sha256, ledger.payload.lock_sha256
        );
        corrections.push(Correction {
            name: "lumi_weight_ratio".to_string(),
            description: ratio_desc,
            version: 1,
            inputs: vec![
                Variable {
                    name: "sample".to_string(),
                    var_type: "string",
                    description: "Sample name from hep-xsec normalization ledger".to_string(),
                },
                Variable {
                    name: "variation".to_string(),
                    var_type: "string",
                    description: "Uniform systematic variation ('nominal', '<nuis>_up/down', 'total_up/down'; non-applicable nuisances evaluate to 1.0)".to_string(),
                },
            ],
            output: Variable {
                name: "lumi_weight_ratio".to_string(),
                var_type: "real",
                description: "Multiplicative ratio to nominal luminosity weight".to_string(),
            },
            data: CategoryNode {
                nodetype: "category",
                input: "sample".to_string(),
                content: maps_to_sample_items(ratio_maps),
            },
        });
    }

    corrections.push(Correction {
        name: "sum_gen_weights".to_string(),
        description: format!(
            "Pinned sum of generator event weights (sum w_i) keyed by sample so downstream processors can assert they ran over the exact pinned MC statistics; hep-xsec v{ver}, ledger_sha256={}",
            ledger.ledger_sha256
        ),
        version: 1,
        inputs: vec![Variable {
            name: "sample".to_string(),
            var_type: "string",
            description: "Sample name from hep-xsec normalization ledger".to_string(),
        }],
        output: Variable {
            name: "sum_gen_weights".to_string(),
            var_type: "real",
            description: "Pinned sum of generator weights (sum w_i)".to_string(),
        },
        data: CategoryNode {
            nodetype: "category",
            input: "sample".to_string(),
            content: sumw_items,
        },
    });

    corrections.push(Correction {
        name: "n_events_raw".to_string(),
        description: format!(
            "Pinned raw unweighted MC event count (N_raw) keyed by sample so downstream processors can assert dataset completeness; hep-xsec v{ver}, ledger_sha256={}",
            ledger.ledger_sha256
        ),
        version: 1,
        inputs: vec![Variable {
            name: "sample".to_string(),
            var_type: "string",
            description: "Sample name from hep-xsec normalization ledger".to_string(),
        }],
        output: Variable {
            name: "n_events_raw".to_string(),
            var_type: "real",
            description: "Pinned raw MC event count (N_raw)".to_string(),
        },
        data: CategoryNode {
            nodetype: "category",
            input: "sample".to_string(),
            content: nraw_items,
        },
    });

    if let Some(items) = mc_stat_rel_items {
        corrections.push(Correction {
            name: "mc_stat_rel".to_string(),
            description: format!(
                "Pinned relative MC statistical uncertainty (sqrt(sum w_i^2) / |sum w_i|) keyed by sample; hep-xsec v{ver}, ledger_sha256={}",
                ledger.ledger_sha256
            ),
            version: 1,
            inputs: vec![Variable {
                name: "sample".to_string(),
                var_type: "string",
                description: "Sample name from hep-xsec normalization ledger".to_string(),
            }],
            output: Variable {
                name: "mc_stat_rel".to_string(),
                var_type: "real",
                description: "Relative MC statistical uncertainty (sqrt(sum w_i^2) / |sum w_i|)"
                    .to_string(),
            },
            data: CategoryNode {
                nodetype: "category",
                input: "sample".to_string(),
                content: items,
            },
        });
    }

    let set = CorrectionSet {
        schema_version: 2,
        description: set_desc,
        corrections,
    };

    Ok(serde_json::to_string_pretty(&set)?)
}

/// Export a [`ReweightPlan`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample) -> scale_factor` under correction name `reweight_lock_xsec` or
/// `reweight_ledger_weight`. Refuses with [`XsecError::ReweightBlocked`] when
/// `plan.payload.any_must_reskim` is true unless `allow_partial` is set.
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

    let (corr_name, kind_label, output_desc) = match plan.payload.kind {
        ReweightKind::LockXsec => (
            "reweight_lock_xsec",
            "lock_xsec",
            "Multiplicative cross-section reweight factor (sigma_new / sigma_old)",
        ),
        ReweightKind::LedgerWeight => (
            "reweight_ledger_weight",
            "ledger_weight",
            "Multiplicative luminosity-weight reweight factor (w_new / w_old)",
        ),
    };

    let partial_note = if has_blocked {
        format!(
            " (PARTIAL: {} blocked sample(s) omitted: {})",
            blocked.len(),
            blocked.join(", ")
        )
    } else {
        String::new()
    };

    let ver = env!("CARGO_PKG_VERSION");
    let set_desc = format!(
        "hep-xsec v{ver} reweight scale factors (kind={kind_label}, plan_sha256={}, old_sha256={}, new_sha256={}){partial_note}",
        plan.plan_sha256, plan.payload.old_sha256, plan.payload.new_sha256
    );
    let corr_desc = format!(
        "Multiplicative reweighting scale factor (new / old) keyed by sample; hep-xsec v{ver}, kind={kind_label}, plan_sha256={}, old_sha256={}, new_sha256={}{partial_note}",
        plan.plan_sha256, plan.payload.old_sha256, plan.payload.new_sha256
    );

    let set = CorrectionSet {
        schema_version: 2,
        description: set_desc,
        corrections: vec![Correction {
            name: corr_name.to_string(),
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
                description: output_desc.to_string(),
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
    use crate::unc::{TotalRule, UncComponent};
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
        assert!(!desc.contains('[') && !desc.contains(']'));

        let corr = &v["corrections"][0];
        assert_eq!(corr["name"], "xsec_pb");
        assert_eq!(corr["version"], 1);
        let cdesc = corr["description"].as_str().unwrap();
        assert!(cdesc.contains(&lock.lock_sha256));
        assert!(!cdesc.contains('[') && !cdesc.contains(']'));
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
        assert!((vars["xsec_top_ttbar_scale_up"] - 923.6 * 1.025).abs() < 1e-9);
        assert!((vars["xsec_top_ttbar_scale_down"] - 923.6 * 0.965).abs() < 1e-9);
        assert!((vars["xsec_pdf4lhc21_up"] - 923.6 * 1.023).abs() < 1e-9);
        assert!((vars["xsec_pdf4lhc21_down"] - 923.6 * 0.977).abs() < 1e-9);
        let tot = sample_unc_with_components().total().unwrap();
        assert!((vars["total_up"] - 923.6 * (1.0 + tot.up)).abs() < 1e-9);
        assert!((vars["total_down"] - 923.6 * (1.0 - tot.down)).abs() < 1e-9);

        // Ratio correction is also emitted alongside xsec_pb.
        let ratio = &v["corrections"][1];
        assert_eq!(ratio["name"], "xsec_ratio");
        let rvars: BTreeMap<String, f64> = ratio["data"]["content"][0]["value"]["content"]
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
        assert!((rvars["nominal"] - 1.0).abs() < 1e-12);
        assert!((rvars["xsec_top_ttbar_scale_up"] - 1.025).abs() < 1e-12);
        assert!((rvars["xsec_top_ttbar_scale_down"] - 0.965).abs() < 1e-12);
    }

    #[test]
    fn export_correctionlib_lock_rejects_down_ge_1_and_combines_intra_sample_shared_tag() {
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

        // Two components sharing a tag in the same sample combine linearly under the canonical
        // `xsec_<tag>` nuisance key (matching Combine 1-for-1).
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
        assert!((vars["xsec_shared_up"] - 923.6 * 1.07).abs() < 1e-9);
        assert!((vars["xsec_shared_down"] - 923.6 * 0.93).abs() < 1e-9);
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
process = "lhc-higgs-wg@interim-2024:ggf"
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
    fn export_correctionlib_ledger_emits_uniform_weight_ratio_and_mc_stats() {
        let mut samples = BTreeMap::new();
        samples.insert(
            "TT_22EE".to_string(),
            LedgerSample {
                name: "TT_22EE".into(),
                dataset: None,
                era: Some("2022EE".into()),
                campaign: Some("Summer22EE".into()),
                sqrt_s_gev: 13600,
                process: Some("lhc-top:ttbar@2026.12".into()),
                params: BTreeMap::new(),
                xsec_pb: 923.6,
                lumi_inv_pb: 26670.0,
                sum_gen_weights: 1_000_000.0,
                n_events_raw: 1_500_000,
                f_neg: Some(0.16),
                n_eff: Some(900_000.0),
                sum_gen_weights_sq: None,
                mc_stat_yield: None,
                mc_stat_rel: None,
                input_digest: None,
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
            total_mc_stat_yield: None,
            correlated_yield_shifts: BTreeMap::new(),
            total_correlated_yield_shift: None,
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let out = export_correctionlib_ledger(&ledger).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema_version"], 2);
        let desc = v["description"].as_str().unwrap();
        assert!(desc.contains(&ledger.ledger_sha256));
        assert!(desc.contains(&"c".repeat(64)));
        assert!(!desc.contains('[') && !desc.contains(']'));

        let corrs = v["corrections"].as_array().unwrap();
        assert_eq!(corrs.len(), 4);
        assert_eq!(corrs[0]["name"], "lumi_weight");
        assert_eq!(corrs[0]["inputs"].as_array().unwrap().len(), 2);
        assert_eq!(corrs[0]["inputs"][0]["name"], "sample");
        assert_eq!(corrs[0]["inputs"][1]["name"], "variation");

        let w = 923.6 * 26670.0 / 1_000_000.0;
        let var_list = corrs[0]["data"]["content"][0]["value"]["content"]
            .as_array()
            .unwrap();
        let nom = var_list.iter().find(|x| x["key"] == "nominal").unwrap()["value"]
            .as_f64()
            .unwrap();
        assert!((nom - w).abs() < 1e-12);

        assert_eq!(corrs[1]["name"], "lumi_weight_ratio");
        assert_eq!(corrs[2]["name"], "sum_gen_weights");
        assert!(
            (corrs[2]["data"]["content"][0]["value"].as_f64().unwrap() - 1_000_000.0).abs() < 1e-12
        );
        assert_eq!(corrs[3]["name"], "n_events_raw");
        assert!(
            (corrs[3]["data"]["content"][0]["value"].as_f64().unwrap() - 1_500_000.0).abs() < 1e-12
        );

        // When ALL samples have `mc_stat_rel`, emit optional 5th correction `mc_stat_rel`
        // (Rich-safe description, no silent `default` key).
        let mut with_mc_payload = ledger.payload.clone();
        let s_tt = with_mc_payload.samples.get_mut("TT_22EE").unwrap();
        s_tt.sum_gen_weights_sq = Some(1_000_000_000.0);
        s_tt.mc_stat_yield = Some(923.6 * 26670.0 * (1_000_000_000.0_f64.sqrt() / 1_000_000.0));
        s_tt.mc_stat_rel = Some(1_000_000_000.0_f64.sqrt() / 1_000_000.0);
        let ledger_all_mc = NormLedger::from_payload(with_mc_payload.clone()).unwrap();
        let out_mc = export_correctionlib_ledger(&ledger_all_mc).unwrap();
        let v_mc: Value = serde_json::from_str(&out_mc).unwrap();
        let corrs_mc = v_mc["corrections"].as_array().unwrap();
        assert_eq!(corrs_mc.len(), 5);
        assert_eq!(corrs_mc[4]["name"], "mc_stat_rel");
        let mc_desc = corrs_mc[4]["description"].as_str().unwrap();
        assert!(mc_desc.contains(&ledger_all_mc.ledger_sha256));
        assert!(!mc_desc.contains('[') && !mc_desc.contains(']'));
        assert!(corrs_mc[4]["data"].get("default").is_none());
        assert_eq!(corrs_mc[4]["inputs"][0]["name"], "sample");
        assert_eq!(corrs_mc[4]["output"]["name"], "mc_stat_rel");
        assert!(
            (corrs_mc[4]["data"]["content"][0]["value"].as_f64().unwrap()
                - 1_000_000_000.0_f64.sqrt() / 1_000_000.0)
                .abs()
                < 1e-12
        );

        // When only a subset of samples carry `mc_stat_rel`, omit the 5th correction to keep 4 corrections.
        let mut partial_payload = with_mc_payload;
        let mut s2 = partial_payload.samples["TT_22EE"].clone();
        s2.name = "TT_22".into();
        s2.sum_gen_weights_sq = None;
        s2.mc_stat_yield = None;
        s2.mc_stat_rel = None;
        partial_payload.samples.insert("TT_22".into(), s2);
        partial_payload.total_expected_yield *= 2.0;
        let ledger_partial = NormLedger::from_payload(partial_payload).unwrap();
        let out_partial = export_correctionlib_ledger(&ledger_partial).unwrap();
        let v_partial: Value = serde_json::from_str(&out_partial).unwrap();
        assert_eq!(v_partial["corrections"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn export_correctionlib_reweight_enforces_must_reskim_guard_and_distinguishes_kind() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "A_safe".to_string(),
            ReweightEntry {
                name: "A_safe".into(),
                old_name: None,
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
                old_name: None,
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

        // Explicit allow_partial exports only the safe entry with kind-specific correction name.
        let ok = export_correctionlib_reweight(&plan, true).unwrap();
        let v: Value = serde_json::from_str(&ok).unwrap();
        assert_eq!(v["schema_version"], 2);
        assert_eq!(v["corrections"][0]["name"], "reweight_lock_xsec");
        let desc = v["description"].as_str().unwrap();
        assert!(desc.contains(&plan.plan_sha256));
        assert!(desc.contains("kind=lock_xsec"));
        assert!(desc.contains(&"1".repeat(64)));
        assert!(desc.contains(&"2".repeat(64)));
        assert!(desc.contains("(PARTIAL:"));
        assert!(!desc.contains('[') && !desc.contains(']'));
        let items = v["corrections"][0]["data"]["content"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["key"], "A_safe");
        assert!((items[0]["value"].as_f64().unwrap() - 1.05).abs() < 1e-12);

        // LedgerWeight reweight plan uses `reweight_ledger_weight`.
        let mut ledger_payload = plan.payload.clone();
        ledger_payload.kind = ReweightKind::LedgerWeight;
        let ledger_plan = ReweightPlan::from_payload(ledger_payload).unwrap();
        let ok_led = export_correctionlib_reweight(&ledger_plan, true).unwrap();
        let vl: Value = serde_json::from_str(&ok_led).unwrap();
        assert_eq!(vl["corrections"][0]["name"], "reweight_ledger_weight");
        assert!(vl["description"]
            .as_str()
            .unwrap()
            .contains("kind=ledger_weight"));

        // Zero exportable entries fails cleanly.
        let mut all_blocked_payload = plan.payload.clone();
        all_blocked_payload.entries.remove("A_safe");
        let all_blocked = ReweightPlan::from_payload(all_blocked_payload).unwrap();
        let err_empty = export_correctionlib_reweight(&all_blocked, true).unwrap_err();
        assert!(matches!(err_empty, XsecError::ExportError(_)));
    }
}
