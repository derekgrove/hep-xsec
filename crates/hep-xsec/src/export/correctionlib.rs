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

use super::samples::{ledger_samples, lock_samples, packs_provenance, ExportSample, NuisanceNames};
use crate::error::{Result, XsecError};
use crate::ledger::{LedgerSample, NormLedger};
use crate::lock::{LockFile, PackRegistry};
use crate::reweight::{ReweightKind, ReweightPlan, ReweightStatus};
use crate::unc::{
    effective_nuisance_components, nuisance_name_from_correlation_key, sample_nuisance_name,
};
use crate::util::normalize_zero;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize)]
struct CorrectionSet<'a> {
    schema_version: u32,
    description: String,
    corrections: Vec<Correction<'a>>,
}

#[derive(Serialize)]
struct Correction<'a> {
    name: &'a str,
    description: String,
    version: u32,
    inputs: Vec<Variable<'a>>,
    output: Variable<'a>,
    data: Category<'a>,
}

#[derive(Serialize)]
struct Variable<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    var_type: &'static str,
    description: &'a str,
}

#[derive(Serialize)]
struct Category<'a> {
    nodetype: &'static str,
    input: &'static str,
    content: Vec<CategoryItem<'a>>,
}

#[derive(Serialize)]
struct CategoryItem<'a> {
    key: &'a str,
    value: Content<'a>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Content<'a> {
    Category(Category<'a>),
    Real(f64),
}

impl<'a> CorrectionSet<'a> {
    fn to_json(description: String, corrections: Vec<Correction<'a>>) -> Result<String> {
        Ok(serde_json::to_string_pretty(&Self {
            schema_version: 2,
            description,
            corrections,
        })?)
    }
}

impl<'a> Correction<'a> {
    /// A correction looked up by sample name, whose output carries the correction's own name.
    fn by_sample(
        name: &'a str,
        description: String,
        sample_description: &'a str,
        output_description: &'a str,
        content: Vec<CategoryItem<'a>>,
    ) -> Self {
        Self {
            name,
            description,
            version: 1,
            inputs: vec![Variable::string("sample", sample_description)],
            output: Variable {
                name,
                var_type: "real",
                description: output_description,
            },
            data: Category::new("sample", content),
        }
    }

    /// Add the `variation` input that the nested categories are keyed by.
    fn with_variations(mut self, variation_description: &'a str) -> Self {
        let variation = Variable::string("variation", variation_description);
        self.inputs.push(variation);
        self
    }
}

impl<'a> Variable<'a> {
    fn string(name: &'a str, description: &'a str) -> Self {
        Self {
            name,
            var_type: "string",
            description,
        }
    }
}

impl<'a> Category<'a> {
    fn new(input: &'static str, content: Vec<CategoryItem<'a>>) -> Self {
        Self {
            nodetype: "category",
            input,
            content,
        }
    }
}

impl<'a> CategoryItem<'a> {
    fn real(key: &'a str, value: f64) -> Self {
        Self {
            key,
            value: Content::Real(value),
        }
    }
}

const ABSOLUTE_VARIATIONS: &str = "Uniform systematic variation ('nominal', '<nuis>_up/down', 'total_up/down'; non-applicable nuisances evaluate to nominal)";
const RATIO_VARIATIONS: &str = "Uniform systematic variation ('nominal', '<nuis>_up/down', 'total_up/down'; non-applicable nuisances evaluate to 1.0)";

/// A relative `(down, up)` shift.
type RelShift = (f64, f64);

/// Key of the total theory shift among a sample's nuisance shifts, which all start with `xsec_`.
const TOTAL: &str = "total";

/// Every sample's value under every variation, where all samples share the same variation keys.
///
/// The nuisance decomposition and naming are those of the Combine/`pyhf` export.
struct VariationTable<'a> {
    /// Each variation key in sorted order, with its position in a row.
    keys: Vec<(String, usize)>,
    /// Per sample: nominal, then the down and up value of each shift.
    absolute: Vec<(&'a str, Vec<f64>)>,
    /// The same relative to nominal; absent when any nominal value is zero.
    ratio: Option<Vec<(&'a str, Vec<f64>)>>,
}

impl<'a> VariationTable<'a> {
    fn new(samples: &[ExportSample<'a>]) -> Result<Self> {
        let mut names = NuisanceNames::default();
        let shifts: Vec<BTreeMap<String, RelShift>> = samples
            .iter()
            .map(|sample| relative_shifts(sample, &mut names))
            .collect::<Result<_>>()?;
        let shift_names: BTreeSet<&String> = shifts.iter().flat_map(BTreeMap::keys).collect();

        let mut keys = vec![("nominal".to_string(), 0)];
        for (idx, name) in shift_names.iter().enumerate() {
            keys.push((format!("{name}_down"), 2 * idx + 1));
            keys.push((format!("{name}_up"), 2 * idx + 2));
        }
        keys.sort_unstable();

        let mut absolute = Vec::with_capacity(samples.len());
        let mut ratio = Vec::with_capacity(samples.len());
        for (sample, shifts) in samples.iter().zip(&shifts) {
            let mut values = vec![normalize_zero(sample.value)];
            let mut ratios = vec![1.0];
            for name in &shift_names {
                let (down, up) = shifts.get(*name).copied().unwrap_or((0.0, 0.0));
                values.extend(shifted_values(sample, name, (down, up))?);
                ratios.extend([1.0 - down, 1.0 + up].map(normalize_zero));
            }
            absolute.push((sample.name, values));
            ratio.push((sample.name, ratios));
        }
        let has_ratio = samples.iter().all(|sample| sample.value != 0.0);
        Ok(Self {
            keys,
            absolute,
            ratio: has_ratio.then_some(ratio),
        })
    }

    fn category_items<'t>(&'t self, rows: &'t [(&'a str, Vec<f64>)]) -> Vec<CategoryItem<'t>> {
        let row_items = |values: &[f64]| {
            let keys = self.keys.iter();
            keys.map(|(key, idx)| CategoryItem::real(key, values[*idx]))
                .collect()
        };
        rows.iter()
            .map(|(name, values)| CategoryItem {
                key: name,
                value: Content::Category(Category::new("variation", row_items(values))),
            })
            .collect()
    }
}

/// The sample's [`TOTAL`] shift and its shift under each named nuisance.
fn relative_shifts(
    sample: &ExportSample<'_>,
    names: &mut NuisanceNames,
) -> Result<BTreeMap<String, RelShift>> {
    let &ExportSample {
        name,
        value,
        signed,
        ..
    } = sample;
    if !value.is_finite() {
        return Err(XsecError::value(
            "correctionlib_value",
            value,
            "must be finite",
        ));
    }
    if !signed && value <= 0.0 {
        return Err(XsecError::ExportError(format!(
            "non-signed sample '{name}' has non-positive central value {value}"
        )));
    }
    let mut shifts = BTreeMap::from([(TOTAL.to_string(), (0.0, 0.0))]);
    let Some(unc) = &sample.unc else {
        return Ok(shifts);
    };
    unc.validate()?;
    let total = unc.total()?;
    if !signed && total.down >= 1.0 {
        return Err(XsecError::InvalidUncertainty(format!(
            "sample '{name}' total down uncertainty {} (>= 1.0) would emit a non-positive value",
            total.down
        )));
    }
    shifts.insert(TOTAL.to_string(), (total.down, total.up));

    for eff in effective_nuisance_components(sample.process, unc)? {
        if eff.down_rel == 0.0 && eff.up_rel == 0.0 {
            continue;
        }
        if !signed && eff.down_rel >= 1.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "sample '{name}' component '{}' has down uncertainty {} (>= 1.0), which would emit a non-positive value",
                eff.component_name, eff.down_rel
            )));
        }
        let base = match &eff.correlation_key {
            Some(key) => nuisance_name_from_correlation_key(key),
            None => sample_nuisance_name(name, &eff.component_name),
        };
        let nuisance = names.assign(eff.correlation_key.as_deref(), &base);
        let (down, up) = shifts.entry(nuisance).or_insert((0.0, 0.0));
        *down += eff.down_rel;
        *up += eff.up_rel;
    }
    Ok(shifts)
}

/// The sample's `[down, up]` values under the relative shift called `shift_name`.
fn shifted_values(
    sample: &ExportSample<'_>,
    shift_name: &str,
    (down_rel, up_rel): RelShift,
) -> Result<[f64; 2]> {
    let nominal = normalize_zero(sample.value);
    let down = normalize_zero(nominal * (1.0 - down_rel));
    let up = normalize_zero(nominal * (1.0 + up_rel));
    let reject = |problem: String| {
        let label = match shift_name {
            TOTAL => "total uncertainty".to_string(),
            nuisance => format!("nuisance '{nuisance}'"),
        };
        Err(XsecError::InvalidUncertainty(format!(
            "sample '{}' {label} {problem}",
            sample.name
        )))
    };
    if !sample.signed && down_rel >= 1.0 {
        return reject(format!(
            "has down uncertainty {down_rel} (>= 1.0), which would emit a non-positive value"
        ));
    }
    if let Some(value) = [up, down].into_iter().find(|value| !value.is_finite()) {
        return Err(XsecError::value(
            "correctionlib_variation",
            value,
            "variation value must be finite",
        ));
    }
    if !sample.signed && (up <= 0.0 || down <= 0.0) {
        return reject(format!(
            "produced non-positive variation (down={down}, up={up})"
        ));
    }
    Ok([down, up])
}

/// Export a [`LockFile`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// providing uniform `(sample, variation) -> xsec_pb` (absolute shifted cross section in pb)
/// and `(sample, variation) -> xsec_ratio` (ratio to nominal, when all samples are non-zero).
pub fn export_correctionlib_lock(
    lock: &LockFile,
    registry: Option<&PackRegistry>,
) -> Result<String> {
    const SAMPLE: &str = "Sample name from hep-xsec lockfile";

    let samples = lock_samples(lock, registry, "correctionlib")?;
    if samples.is_empty() {
        return Err(XsecError::ExportError(
            "lockfile contains no samples to export to correctionlib".to_string(),
        ));
    }
    let table = VariationTable::new(&samples)?;
    let packs = packs_provenance(&lock.payload.packs);
    let provenance = format!("lock_sha256={}, packs=({packs})", lock.lock_sha256);

    let mut corrections = vec![Correction::by_sample(
        "xsec_pb",
        format!("Absolute shifted effective cross sections in pb keyed by (sample, variation); uniform non-ragged variation keys matching Combine nuisance names (do not stack total_up/total_down with individual nuisances; signed samples scale as nominal * (1 + up / 1 - down)); hep-xsec v{VERSION}, {provenance}"),
        SAMPLE,
        "Absolute shifted effective cross section in pb",
        table.category_items(&table.absolute),
    )
    .with_variations(ABSOLUTE_VARIATIONS)];
    if let Some(ratio) = &table.ratio {
        let ratio = Correction::by_sample(
            "xsec_ratio",
            format!("Multiplicative cross-section variation ratio (shifted_xsec / nominal_xsec) keyed by (sample, variation); evaluates to 1.0 for nominal and non-applicable nuisances (do not stack total_up/total_down with individual nuisances); hep-xsec v{VERSION}, {provenance}"),
            SAMPLE,
            "Multiplicative ratio to nominal cross section",
            table.category_items(ratio),
        );
        corrections.push(ratio.with_variations(RATIO_VARIATIONS));
    }

    let description = format!(
        "hep-xsec v{VERSION} cross sections ({provenance}). Values in xsec_pb are absolute shifted cross sections in pb (xsec_ratio gives multiplicative ratios to nominal). Do not stack total_up/total_down with individual nuisance components. Signed samples preserve sign via nominal * (1 + up) and nominal * (1 - down)."
    );
    CorrectionSet::to_json(description, corrections)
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
    const SAMPLE: &str = "Sample name from hep-xsec normalization ledger";

    let samples = ledger_samples(ledger, |sample| sample.lumi_weight.weight())?;
    if samples.is_empty() {
        return Err(XsecError::ExportError(
            "normalization ledger contains no samples to export to correctionlib".to_string(),
        ));
    }
    let table = VariationTable::new(&samples)?;
    let sum_gen_weights = ledger_items(ledger, |sample| {
        let sum = sample.sum_gen_weights;
        if !sum.is_finite() {
            return Err(XsecError::value("sum_gen_weights", sum, "must be finite"));
        }
        Ok(sum)
    })?;
    let n_events_raw = ledger_items(ledger, |sample| Ok(sample.n_events_raw as f64))?;
    let ledger_sha = format!("ledger_sha256={}", ledger.ledger_sha256);
    let provenance = format!(
        "{ledger_sha}, lock_sha256={}, packs=({})",
        ledger.payload.lock_sha256,
        packs_provenance(&ledger.payload.packs)
    );
    let mut corrections = vec![Correction::by_sample(
        "lumi_weight",
        format!("Absolute shifted per-event luminosity weights (sigma_eff * L / sum_gen_weights) keyed by (sample, variation); uniform non-ragged variation keys matching Combine nuisance names (do not stack total_up/total_down with individual nuisances; signed samples scale as nominal * (1 + up / 1 - down)); hep-xsec v{VERSION}, {provenance}"),
        SAMPLE,
        "Absolute shifted per-event luminosity weight (sigma_eff * L / sum_gen_weights)",
        table.category_items(&table.absolute),
    )
    .with_variations(ABSOLUTE_VARIATIONS)];
    if let Some(ratio) = &table.ratio {
        let ratio = Correction::by_sample(
            "lumi_weight_ratio",
            format!("Multiplicative luminosity-weight variation ratio (shifted_weight / nominal_weight) keyed by (sample, variation); evaluates to 1.0 for nominal and non-applicable nuisances (do not stack total_up/total_down with individual nuisances); hep-xsec v{VERSION}, {provenance}"),
            SAMPLE,
            "Multiplicative ratio to nominal luminosity weight",
            table.category_items(ratio),
        );
        corrections.push(ratio.with_variations(RATIO_VARIATIONS));
    }
    corrections.push(Correction::by_sample(
        "sum_gen_weights",
        format!("Pinned sum of generator event weights (sum w_i) keyed by sample so downstream processors can assert they ran over the exact pinned MC statistics; hep-xsec v{VERSION}, {ledger_sha}"),
        SAMPLE,
        "Pinned sum of generator weights (sum w_i)",
        sum_gen_weights,
    ));
    corrections.push(Correction::by_sample(
        "n_events_raw",
        format!("Pinned raw unweighted MC event count (N_raw) keyed by sample so downstream processors can assert dataset completeness; hep-xsec v{VERSION}, {ledger_sha}"),
        SAMPLE,
        "Pinned raw MC event count (N_raw)",
        n_events_raw,
    ));
    let mut mc_stat_note = "";
    if ledger
        .payload
        .samples
        .values()
        .all(|sample| sample.mc_stat_rel.is_some())
    {
        let mc_stat_rel = ledger_items(ledger, |sample| {
            let rel = sample.mc_stat_rel.unwrap_or_default();
            if !rel.is_finite() || rel < 0.0 {
                return Err(XsecError::value(
                    "mc_stat_rel",
                    rel,
                    "must be finite and >= 0",
                ));
            }
            Ok(rel)
        })?;
        mc_stat_note = ", and mc_stat_rel exposes pinned relative MC statistical uncertainties";
        corrections.push(Correction::by_sample(
            "mc_stat_rel",
            format!("Pinned relative MC statistical uncertainty (sqrt(sum w_i^2) / |sum w_i|) keyed by sample; hep-xsec v{VERSION}, {ledger_sha}"),
            SAMPLE,
            "Relative MC statistical uncertainty (sqrt(sum w_i^2) / |sum w_i|)",
            mc_stat_rel,
        ));
    }

    let description = format!(
        "hep-xsec v{VERSION} normalization ledger weights ({provenance}). Values in lumi_weight are absolute shifted per-event weights (lumi_weight_ratio gives multiplicative ratios to nominal); sum_gen_weights and n_events_raw expose pinned MC statistics for processor assertions{mc_stat_note}. Do not stack total_up/total_down with individual nuisance components. Signed samples preserve sign via nominal * (1 + up) and nominal * (1 - down)."
    );
    CorrectionSet::to_json(description, corrections)
}

/// One checked number per ledger sample.
fn ledger_items(
    ledger: &NormLedger,
    value: impl Fn(&LedgerSample) -> Result<f64>,
) -> Result<Vec<CategoryItem<'_>>> {
    let samples = ledger.payload.samples.iter();
    samples
        .map(|(name, sample)| Ok(CategoryItem::real(name, normalize_zero(value(sample)?))))
        .collect()
}

/// Export a [`ReweightPlan`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample) -> scale_factor` under correction name `reweight_lock_xsec` or
/// `reweight_ledger_weight`. Refuses with [`XsecError::ReweightBlocked`] when
/// `plan.payload.any_must_reskim` is true unless `allow_partial` is set.
pub fn export_correctionlib_reweight(plan: &ReweightPlan, allow_partial: bool) -> Result<String> {
    plan.verify_hash()?;
    let payload = &plan.payload;
    let (blocked_entries, usable_entries): (Vec<_>, Vec<_>) = payload
        .entries
        .iter()
        .partition(|(_, entry)| entry.must_reskim || entry.status == ReweightStatus::MustReskim);
    let mut blocked: BTreeSet<&String> = payload.blocked_samples.iter().collect();
    blocked.extend(blocked_entries.iter().map(|(name, _)| *name));
    let blocked: Vec<String> = blocked.into_iter().cloned().collect();
    let has_blocked = payload.any_must_reskim || !blocked.is_empty();
    if has_blocked && !allow_partial {
        return Err(XsecError::ReweightBlocked {
            count: blocked.len().max(1),
            samples: blocked,
        });
    }

    let mut items = Vec::with_capacity(usable_entries.len());
    for (name, entry) in usable_entries {
        let scale_factor = entry.scale_factor.ok_or_else(|| {
            XsecError::ExportError(format!(
                "non-blocked reweight entry '{name}' is missing scale_factor"
            ))
        })?;
        if !scale_factor.is_finite() {
            return Err(XsecError::value(
                "scale_factor",
                scale_factor,
                "must be finite",
            ));
        }
        items.push(CategoryItem::real(name, normalize_zero(scale_factor)));
    }
    if items.is_empty() {
        return Err(XsecError::ExportError(
            "reweight plan contains zero exportable non-blocked entries".to_string(),
        ));
    }

    let (name, output_description) = match payload.kind {
        ReweightKind::LockXsec => (
            "reweight_lock_xsec",
            "Multiplicative cross-section reweight factor (sigma_new / sigma_old)",
        ),
        ReweightKind::LedgerWeight => (
            "reweight_ledger_weight",
            "Multiplicative luminosity-weight reweight factor (w_new / w_old)",
        ),
    };
    let kind = payload.kind.as_str();
    let hashes = format!(
        "plan_sha256={}, old_sha256={}, new_sha256={}",
        plan.plan_sha256, payload.old_sha256, payload.new_sha256
    );
    let partial_note = if has_blocked {
        format!(
            " (PARTIAL: {} blocked sample(s) omitted: {})",
            blocked.len(),
            blocked.join(", ")
        )
    } else {
        String::new()
    };
    let mut correction = Correction::by_sample(
        name,
        format!("Multiplicative reweighting scale factor (new / old) keyed by sample; hep-xsec v{VERSION}, kind={kind}, {hashes}{partial_note}"),
        "Sample name from hep-xsec reweight plan",
        output_description,
        items,
    );
    correction.output.name = "scale_factor";
    CorrectionSet::to_json(
        format!("hep-xsec v{VERSION} reweight scale factors (kind={kind}, {hashes}){partial_note}"),
        vec![correction],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{LedgerSample, LumiWeight, NormLedgerPayload};
    use crate::lock::LockedPackRef;
    use crate::lock::{LockPayload, LockedSample};
    use crate::reweight::{ReskimReason, ReweightEntry, ReweightKind};
    use crate::unc::TheoryUnc;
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
