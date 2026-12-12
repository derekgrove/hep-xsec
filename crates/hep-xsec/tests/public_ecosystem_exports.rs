#![cfg(feature = "bundled-packs")]
//! # Public Downstream Ecosystem Export & Off-Node Audit Verification Suite (v0.2.0)
//!
//! Independently validates the structural schemas, physics accuracy, and cryptographic provenance
//! contracts of all v0.2.0 ecosystem adapters:
//!
//! 1. **`correctionlib` v2 (`CorrectionSet`):** pure-Rust schema validator and JSON tree evaluator
//!    proving `schema_version == 2`, zero silent `default` fallbacks, typed `inputs`/`output`,
//!    exact hash stamping (`lock_sha256` / `ledger_sha256` + pack digests), `< 1e-12` rel accuracy
//!    across exact and off-node samples (`lock`, `ledger`, `reweight`), `must_reskim` refusal,
//!    and rejection of non-signed `down >= 1.0`.
//! 2. **CMS Combine / `hep-combine` / `pyhf`:** verifies asymmetric `lnN` fidelity (e.g. HH
//!    `+7.3% / -21.0%` -> `(0.790, 1.073)` and `0.790000/1.073000` with zero symmetrization and
//!    zero reciprocal `1/k` distortion), `down >= 1.0` and non-positive rate rejection, correlated
//!    nuisance merging with `group = ...` declarations, and both lockfile (`xsec_pb`) and ledger
//!    (`expected_yield` + `ledger_sha256`) exports.
//! 3. **`hep-fig` `curve1d`:** verifies 1D bundled (`lhc-higgs-wg@yr4:ggf`, `interim-2024:ggf`)
//!    and PCHIP curves, 2D rectilinear slices, split bands (`scale`/`thu`, `pdf`, `alphas` /
//!    `pdf_alphas`, `total`), exact tabulated node markers with asymmetric `errors_lo`/`errors_hi`,
//!    strict `y_lo <= y <= y_hi` ordering, primary citations, pack SHA-256 stamping, and both
//!    mass-scan and heterogeneous `export_fig_lock` outputs.
//! 4. **Off-node `hep-xsec audit`:** proves `audit_table_against_lock_resolved(..., Some(&reg), ...)`
//!    matches off-node interpolated samples (`m_h = 125.25`) cleanly and detects numerical drift.

use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::export::{
    build_combine_from_ledger, build_combine_from_lock, cited_keys, export_combine_datacard,
    export_combine_json, export_correctionlib_ledger, export_correctionlib_lock,
    export_correctionlib_reweight, export_fig_lock, export_fig_process_curve, CombineExport,
    CombineOptions, FigOptions,
};
use hep_xsec::import::{audit_table_against_lock_resolved, TableAuditStatus, TableFormat};
use hep_xsec::{
    build_ledger, build_lock, bundled_registry, plan_reweight, AnalysisManifest, LedgerManifest,
    LedgerOptions, LockOptions, Pack, SqrtSGeV, XsecError, XsecUnit,
};
use serde_json::Value;

fn assert_rel_close(label: &str, actual: f64, expected: f64, rel_tol: f64) {
    let denom = actual.abs().max(expected.abs()).max(1e-30);
    let rel_diff = (actual - expected).abs() / denom;
    assert!(
        rel_diff <= rel_tol,
        "{label}: actual={actual:.16e} disagrees with expected={expected:.16e} (rel_diff={rel_diff:.3e} > {rel_tol:.3e})"
    );
}

// ============================================================================
// Pure-Rust `correctionlib` schema v2 validator & evaluator
// ============================================================================

fn validate_correction_set_v2(root: &Value, expected_corr_name: &str, expected_inputs: &[&str]) {
    let obj = root
        .as_object()
        .expect("CorrectionSet root must be a JSON object");
    assert_eq!(
        obj.get("schema_version").and_then(Value::as_u64),
        Some(2),
        "CorrectionSet schema_version must be integer 2"
    );
    let desc = obj
        .get("description")
        .and_then(Value::as_str)
        .expect("CorrectionSet.description must be a string");
    assert!(
        !desc.trim().is_empty(),
        "CorrectionSet.description must be non-empty"
    );

    let corrections = obj
        .get("corrections")
        .and_then(Value::as_array)
        .expect("CorrectionSet.corrections must be a JSON array");
    assert!(
        !corrections.is_empty(),
        "CorrectionSet.corrections must be non-empty"
    );

    let corr = corrections
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some(expected_corr_name))
        .unwrap_or_else(|| {
            panic!("missing correction '{expected_corr_name}' in corrections array")
        });
    assert!(
        corr.get("version").and_then(Value::as_u64).unwrap_or(0) >= 1,
        "Correction.version must be >= 1"
    );
    assert!(
        corr.get("description")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty()),
        "Correction.description must be non-empty"
    );

    let inputs = corr
        .get("inputs")
        .and_then(Value::as_array)
        .expect("Correction.inputs must be an array");
    assert_eq!(inputs.len(), expected_inputs.len());
    for (inp, &exp_name) in inputs.iter().zip(expected_inputs.iter()) {
        assert_eq!(inp.get("name").and_then(Value::as_str), Some(exp_name));
        assert_eq!(
            inp.get("type").and_then(Value::as_str),
            Some("string"),
            "input '{exp_name}' must have type 'string'"
        );
        assert!(inp
            .get("description")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty()));
    }

    let output = corr
        .get("output")
        .and_then(Value::as_object)
        .expect("Correction.output must be an object");
    assert!(output
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty()));
    assert_eq!(output.get("type").and_then(Value::as_str), Some("real"));
    assert!(output
        .get("description")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty()));

    let data = corr.get("data").expect("Correction.data must exist");
    validate_category_node(data, expected_inputs, 0);
}

fn validate_category_node(node: &Value, expected_inputs: &[&str], depth: usize) {
    let obj = node
        .as_object()
        .unwrap_or_else(|| panic!("category node at depth {depth} must be a JSON object"));
    assert_eq!(
        obj.get("nodetype").and_then(Value::as_str),
        Some("category"),
        "node at depth {depth} must have nodetype == 'category'"
    );
    assert_eq!(
        obj.get("input").and_then(Value::as_str),
        Some(expected_inputs[depth]),
        "category node at depth {depth} must match input '{}'",
        expected_inputs[depth]
    );
    assert!(
        obj.get("default").is_none(),
        "category node for '{}' must NOT declare a silent 'default' fallback",
        expected_inputs[depth]
    );

    let content = obj
        .get("content")
        .and_then(Value::as_array)
        .expect("category.content must be an array");
    assert!(
        !content.is_empty(),
        "category.content for '{}' must be non-empty",
        expected_inputs[depth]
    );

    let mut seen_keys = BTreeSet::new();
    let is_leaf = depth + 1 == expected_inputs.len();
    for item in content {
        let item_obj = item
            .as_object()
            .expect("category content entry must be an object");
        let key = item_obj
            .get("key")
            .and_then(Value::as_str)
            .expect("category content item.key must be a string");
        assert!(
            seen_keys.insert(key.to_string()),
            "duplicate category key '{key}' at input '{}'",
            expected_inputs[depth]
        );
        let val = item_obj
            .get("value")
            .expect("category content item.value must exist");
        if is_leaf {
            let num = val.as_f64().unwrap_or_else(|| {
                panic!("leaf value for key '{key}' must be a JSON number, got {val}")
            });
            assert!(
                num.is_finite(),
                "leaf value for key '{key}' must be finite, got {num}"
            );
        } else {
            validate_category_node(val, expected_inputs, depth + 1);
        }
    }
}

fn eval_correction_v2(root: &Value, corr_name: &str, args: &[&str]) -> Result<f64, String> {
    let corr = root["corrections"]
        .as_array()
        .ok_or("missing corrections array")?
        .iter()
        .find(|c| c["name"].as_str() == Some(corr_name))
        .ok_or_else(|| format!("unknown correction '{corr_name}'"))?;
    let inputs = corr["inputs"].as_array().ok_or("missing inputs")?;
    if inputs.len() != args.len() {
        return Err(format!(
            "correction '{corr_name}' expects {} input(s), got {}",
            inputs.len(),
            args.len()
        ));
    }
    let mut current = &corr["data"];
    for (depth, &arg) in args.iter().enumerate() {
        if current.get("nodetype").and_then(Value::as_str) != Some("category") {
            return Err(format!("expected category node at depth {depth}"));
        }
        let content = current["content"]
            .as_array()
            .ok_or("category missing content array")?;
        let found = content
            .iter()
            .find(|item| item["key"].as_str() == Some(arg))
            .ok_or_else(|| {
                format!(
                    "key '{arg}' not found for input '{}' (no default)",
                    inputs[depth]["name"].as_str().unwrap_or("?")
                )
            })?;
        current = &found["value"];
    }
    current
        .as_f64()
        .ok_or_else(|| format!("expected numeric leaf, got {current}"))
}

// ============================================================================
// 1. correctionlib v2 contract validator & numerical evaluation tests
// ============================================================================

#[test]
fn correctionlib_v2_lock_ledger_reweight_schema_evaluation_and_guards() {
    let mut reg = bundled_registry().unwrap();

    // Multi-sample lockfile with exact scalar, BR^2 product, and off-node interpolated sample.
    let m_v1 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "TTTo2L2Nu_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]

[[sample]]
name = "ggF_offnode_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }
"#,
    )
    .unwrap();
    let lock = build_lock(&m_v1, &reg, LockOptions::new()).unwrap().lock;

    // 1a. `export_correctionlib_lock`: requires registry for off-node sample, validates v2 schema & hashes.
    assert!(matches!(
        export_correctionlib_lock(&lock, None),
        Err(XsecError::ExportError(_))
    ));
    let lock_cset_str = export_correctionlib_lock(&lock, Some(&reg)).unwrap();
    let lock_cset: Value = serde_json::from_str(&lock_cset_str).unwrap();
    validate_correction_set_v2(&lock_cset, "xsec_pb", &["sample", "variation"]);

    let desc = lock_cset["description"].as_str().unwrap();
    assert!(desc.contains(&lock.lock_sha256));
    for (pack_ed, pref) in &lock.payload.packs {
        let token = format!("{pack_ed}={}", pref.sha256);
        assert!(
            desc.contains(&token),
            "CorrectionSet.description missing pack digest '{token}': {desc}"
        );
    }

    // Evaluate exact TT_22 directly from parsed JSON and compare against lockfile to < 1e-12 rel.
    let tt_s = &lock.payload.samples["TT_22"];
    let tt_xsec = tt_s.xsec_pb.unwrap();
    let tt_unc = tt_s.unc.as_ref().unwrap();
    let tt_tot = tt_unc.total().unwrap();
    assert_rel_close(
        "TT_22 nominal",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "nominal"]).unwrap(),
        tt_xsec,
        1e-12,
    );
    assert_rel_close(
        "TT_22 top_ttbar_scale_up",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "top_ttbar_scale_up"]).unwrap(),
        tt_xsec * (1.0 + tt_unc.components["scale"].up),
        1e-12,
    );
    assert_rel_close(
        "TT_22 top_ttbar_scale_down",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "top_ttbar_scale_down"]).unwrap(),
        tt_xsec * (1.0 - tt_unc.components["scale"].down),
        1e-12,
    );
    assert_rel_close(
        "TT_22 pdf4lhc21_up",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "pdf4lhc21_up"]).unwrap(),
        tt_xsec * (1.0 + tt_unc.components["pdf_alphas"].up),
        1e-12,
    );
    assert_rel_close(
        "TT_22 total_up",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "total_up"]).unwrap(),
        tt_xsec * (1.0 + tt_tot.up),
        1e-12,
    );
    assert_rel_close(
        "TT_22 total_down",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "total_down"]).unwrap(),
        tt_xsec * (1.0 - tt_tot.down),
        1e-12,
    );

    // Evaluate off-node ggF_offnode_22EE directly from parsed JSON and compare against registry lookup!
    let ggf_direct = reg
        .lookup(
            "lhc-higgs-wg@interim-2024:ggf",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &BTreeMap::from([("m_h".to_string(), 125.25)]),
        )
        .unwrap();
    let ggf_xsec = ggf_direct.eval.xsec.pb();
    let ggf_tot = ggf_direct.eval.unc.total().unwrap();
    assert_rel_close(
        "ggF_offnode_22EE nominal",
        eval_correction_v2(&lock_cset, "xsec_pb", &["ggF_offnode_22EE", "nominal"]).unwrap(),
        ggf_xsec,
        1e-12,
    );
    assert_rel_close(
        "ggF_offnode_22EE higgs_ggf_thu_up",
        eval_correction_v2(
            &lock_cset,
            "xsec_pb",
            &["ggF_offnode_22EE", "higgs_ggf_thu_up"],
        )
        .unwrap(),
        ggf_xsec * (1.0 + ggf_direct.eval.unc.components["thu"].up),
        1e-12,
    );
    assert_rel_close(
        "ggF_offnode_22EE higgs_ggf_thu_down",
        eval_correction_v2(
            &lock_cset,
            "xsec_pb",
            &["ggF_offnode_22EE", "higgs_ggf_thu_down"],
        )
        .unwrap(),
        ggf_xsec * (1.0 - ggf_direct.eval.unc.components["thu"].down),
        1e-12,
    );
    assert_rel_close(
        "ggF_offnode_22EE total_down",
        eval_correction_v2(&lock_cset, "xsec_pb", &["ggF_offnode_22EE", "total_down"]).unwrap(),
        ggf_xsec * (1.0 - ggf_tot.down),
        1e-12,
    );

    // Unknown sample or variation MUST fail evaluation (no silent default).
    assert!(eval_correction_v2(&lock_cset, "xsec_pb", &["NONEXISTENT", "nominal"]).is_err());
    assert!(eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "typo_up"]).is_err());

    // 1b. `export_correctionlib_ledger`: `(sample, era, variation) -> lumi_weight`!
    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"

[[sample]]
name = "TT_22"
sum_gen_weights = 24800000.0
n_events_raw = 35000000
f_neg = 0.145

[[sample]]
name = "TTTo2L2Nu_22EE"
sum_gen_weights = 15400000.0
n_events_raw = 22000000
f_neg = 0.15

[[sample]]
name = "ggF_offnode_22EE"
sum_gen_weights = 3100000.0
n_events_raw = 5000000
f_neg = 0.19
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let ledger_cset_str = export_correctionlib_ledger(&ledger).unwrap();
    let ledger_cset: Value = serde_json::from_str(&ledger_cset_str).unwrap();
    validate_correction_set_v2(&ledger_cset, "lumi_weight", &["sample", "era", "variation"]);

    let ldesc = ledger_cset["description"].as_str().unwrap();
    assert!(ldesc.contains(&ledger.ledger_sha256));
    assert!(ldesc.contains(&ledger.payload.lock_sha256));
    for (pack_ed, pref) in &ledger.payload.packs {
        assert!(ldesc.contains(&format!("{pack_ed}={}", pref.sha256)));
    }

    for (sname, era) in [
        ("TT_22", "Summer22"),
        ("TTTo2L2Nu_22EE", "Summer22EE"),
        ("ggF_offnode_22EE", "Summer22EE"),
    ] {
        let s = &ledger.payload.samples[sname];
        let w = s.lumi_weight.weight();
        let tot = s.unc.as_ref().unwrap().total().unwrap();
        assert_rel_close(
            &format!("ledger {sname} nominal"),
            eval_correction_v2(&ledger_cset, "lumi_weight", &[sname, era, "nominal"]).unwrap(),
            w,
            1e-12,
        );
        assert_rel_close(
            &format!("ledger {sname} total_up"),
            eval_correction_v2(&ledger_cset, "lumi_weight", &[sname, era, "total_up"]).unwrap(),
            w * (1.0 + tot.up),
            1e-12,
        );
        assert_rel_close(
            &format!("ledger {sname} total_down"),
            eval_correction_v2(&ledger_cset, "lumi_weight", &[sname, era, "total_down"]).unwrap(),
            w * (1.0 - tot.down),
            1e-12,
        );
    }
    // Wrong era raises key error!
    assert!(eval_correction_v2(
        &ledger_cset,
        "lumi_weight",
        &["TT_22", "Summer22EE", "nominal"]
    )
    .is_err());

    // 1c. `export_correctionlib_reweight`: refuses `must_reskim` unless `allow_partial = true`.
    let m_v2 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "TTTo2L2Nu_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = [{ value = 0.330, source = "UpdatedBR" }, { value = 0.330, source = "UpdatedBR" }]

[[sample]]
name = "ggF_offnode_22EE"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }
"#,
    )
    .unwrap();
    let lock_v2 = build_lock(&m_v2, &reg, LockOptions::new()).unwrap().lock;
    let plan = plan_reweight(&lock, &lock_v2, Some(&reg)).unwrap();
    assert!(plan.any_must_reskim);
    assert_eq!(plan.blocked_samples, vec!["ggF_offnode_22EE".to_string()]);

    assert!(matches!(
        export_correctionlib_reweight(&plan, false),
        Err(XsecError::ReweightBlocked { count: 1, .. })
    ));

    let rw_cset_str = export_correctionlib_reweight(&plan, true).unwrap();
    let rw_cset: Value = serde_json::from_str(&rw_cset_str).unwrap();
    validate_correction_set_v2(&rw_cset, "reweight_scale", &["sample"]);
    assert!(rw_cset["description"]
        .as_str()
        .unwrap()
        .contains(&plan.old_sha256));
    assert!(rw_cset["description"]
        .as_str()
        .unwrap()
        .contains(&plan.new_sha256));
    assert!(rw_cset["description"]
        .as_str()
        .unwrap()
        .contains("[PARTIAL:"));
    assert_rel_close(
        "reweight TT_22 scale_factor",
        eval_correction_v2(&rw_cset, "reweight_scale", &["TT_22"]).unwrap(),
        1.0,
        1e-12,
    );
    assert_rel_close(
        "reweight TTTo2L2Nu_22EE scale_factor",
        eval_correction_v2(&rw_cset, "reweight_scale", &["TTTo2L2Nu_22EE"]).unwrap(),
        plan.entries["TTTo2L2Nu_22EE"].scale_factor.unwrap(),
        1e-12,
    );
    assert!(eval_correction_v2(&rw_cset, "reweight_scale", &["ggF_offnode_22EE"]).is_err());

    // 1d. Reject non-signed `down >= 1.0` with `InvalidUncertainty`.
    let bad_down_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "bad-down"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "BadDown:2026"
arxiv = "2601.77777"
[[process]]
id = "huge_unc"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "BadDown:2026"
unit = "pb"
value = 1.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 100.0, up = 20.0 }
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(bad_down_pack).unwrap();
    let m_bad = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "HugeUnc"
process = "bad-down:huge_unc"
"#,
    )
    .unwrap();
    let lock_bad = build_lock(&m_bad, &reg, LockOptions::new()).unwrap().lock;
    assert!(matches!(
        export_correctionlib_lock(&lock_bad, Some(&reg)),
        Err(XsecError::InvalidUncertainty(_))
    ));
}

// ============================================================================
// 2. hep-combine / CMS Combine / pyhf contract proofs
// ============================================================================

#[test]
fn combine_and_pyhf_preserve_asymmetry_merge_correlated_tags_and_reject_invalid_rates() {
    let mut reg = bundled_registry().unwrap();
    let custom_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "combine-test"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "LHCHWG:HH"
arxiv = "1910.00012"

[[process]]
id = "gghh_sm"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO FTapprox" }
source = "LHCHWG:HH"
origin = { kind = "transcribed", locator = "LHCHWG HH summary", printed = "34.13 fb" }
unit = "fb"
value = 34.13
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 21.0, up = 7.3, correlation = "hh_scale_mtop" }
pdf_alphas = { down = 3.0, up = 3.0, correlation = "pdf4lhc21" }

[[process]]
id = "down_ge_1"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "LHCHWG:HH"
unit = "pb"
value = 1.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 105.0, up = 10.0 }

[[process]]
id = "signed_neg"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "LHCHWG:HH"
unit = "pb"
signed = true
value = -1.5
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(custom_pack).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggHH_SM"
campaign = "Summer22EE"
process = "combine-test:gghh_sm"

[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "WpH_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:wph"
params = { m_h = 125.09 }

[[sample]]
name = "WmH_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:wmh"
params = { m_h = 125.09 }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let opts = CombineOptions::new()
        .with_bin_name("sr_hh_4b")
        .with_signal_processes(vec!["ggHH_SM".to_string()]);

    // 2a. Lockfile Combine export (`rates_kind == "xsec_pb"`).
    let exp_lock = build_combine_from_lock(&lock, Some(&reg), &opts).unwrap();
    assert_eq!(exp_lock.schema, "xsec-combine/0");
    assert_eq!(exp_lock.lock_sha256, lock.lock_sha256);
    assert!(exp_lock.ledger_sha256.is_none());
    assert_eq!(exp_lock.rates_kind, "xsec_pb");
    assert_rel_close("ggHH rate pb", exp_lock.rates["ggHH_SM"], 0.03413, 1e-12);
    assert_rel_close("TT rate pb", exp_lock.rates["TT_22EE"], 923.6, 1e-12);

    // JSON round-trip preserves CombineExport exactly.
    let exp_json = export_combine_json(&exp_lock).unwrap();
    let reparsed: CombineExport = serde_json::from_str(&exp_json).unwrap();
    assert_eq!(reparsed, exp_lock);

    // Strongly asymmetric HH uncertainty (+7.3% / -21.0%) preserved verbatim: (0.790, 1.073)!
    let hh_scale = exp_lock
        .nuisances
        .iter()
        .find(|n| n.name == "xsec_hh_scale_mtop")
        .expect("missing xsec_hh_scale_mtop nuisance");
    assert_eq!(hh_scale.distribution, "lnN");
    assert_rel_close(
        "HH scale k_down",
        hh_scale.effects["ggHH_SM"].0,
        0.790,
        1e-12,
    );
    assert_rel_close("HH scale k_up", hh_scale.effects["ggHH_SM"].1, 1.073, 1e-12);
    assert_rel_close(
        "HH pyhf lo",
        hh_scale.pyhf_normsys["ggHH_SM"].lo,
        0.790,
        1e-12,
    );
    assert_rel_close(
        "HH pyhf hi",
        hh_scale.pyhf_normsys["ggHH_SM"].hi,
        1.073,
        1e-12,
    );

    // Correlated nuisances merge across samples sharing a correlation tag!
    let pdf21 = exp_lock
        .nuisances
        .iter()
        .find(|n| n.name == "xsec_pdf4lhc21")
        .expect("missing merged xsec_pdf4lhc21 nuisance");
    assert_eq!(pdf21.effects.len(), 2);
    assert!(pdf21.effects.contains_key("ggHH_SM") && pdf21.effects.contains_key("TT_22EE"));
    assert_rel_close("HH pdf k_down", pdf21.effects["ggHH_SM"].0, 0.970, 1e-12);
    assert_rel_close("HH pdf k_up", pdf21.effects["ggHH_SM"].1, 1.030, 1e-12);

    let wh_scale = exp_lock
        .nuisances
        .iter()
        .find(|n| n.name == "xsec_higgs_wh_scale")
        .expect("missing merged xsec_higgs_wh_scale nuisance");
    assert_eq!(wh_scale.effects.len(), 2);
    assert!(wh_scale.effects.contains_key("WpH_22EE") && wh_scale.effects.contains_key("WmH_22EE"));

    // Groups properly categorize scale, pdf, pdf_alphas, alphas, mtop, and overall theory_xsec.
    assert!(exp_lock.groups["theory_scale"].contains(&"xsec_hh_scale_mtop".to_string()));
    assert!(exp_lock.groups["theory_scale"].contains(&"xsec_top_ttbar_scale".to_string()));
    assert!(exp_lock.groups["theory_scale"].contains(&"xsec_higgs_wh_scale".to_string()));
    assert!(exp_lock.groups["theory_pdf"].contains(&"xsec_pdf4lhc15".to_string()));
    assert!(exp_lock.groups["theory_pdf_alphas"].contains(&"xsec_pdf4lhc21".to_string()));
    assert_eq!(
        exp_lock.groups["theory_xsec"].len(),
        exp_lock.nuisances.len()
    );

    // Emitted datacard text preserves exact `0.790000/1.073000` AND avoids `1/k` distortion on +/-3% (`0.970000/1.030000`)!
    let card_lock = export_combine_datacard(&exp_lock, &opts).unwrap();
    assert!(card_lock.contains(&format!("# lock_sha256: {}", lock.lock_sha256)));
    assert!(card_lock.contains("# rates_kind: xsec_pb"));
    assert!(card_lock.contains("imax 1 number of channels"));
    assert!(card_lock.contains("jmax 3 number of backgrounds"));
    assert!(card_lock.contains("0.790000/1.073000"));
    assert!(
        card_lock.contains("0.970000/1.030000"),
        "symmetric +/-3.0% must emit explicit 0.970000/1.030000 (NOT single-number 1.030000 which means 1/1.03=0.970874!):\n{card_lock}"
    );
    assert!(card_lock.contains("theory_scale group = "));
    assert!(card_lock.contains("theory_pdf group = "));
    assert!(card_lock.contains("theory_pdf_alphas group = "));
    assert!(card_lock.contains("theory_xsec group = "));

    // 2b. Ledger Combine export (`rates_kind == "expected_yield"`, `ledger_sha256` stamped!).
    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"

[[sample]]
name = "ggHH_SM"
sum_gen_weights = 500000.0
n_events_raw = 500000
[[sample]]
name = "TT_22EE"
sum_gen_weights = 80000000.0
n_events_raw = 115000000
f_neg = 0.145
[[sample]]
name = "WpH_22EE"
sum_gen_weights = 400000.0
n_events_raw = 500000
f_neg = 0.10
[[sample]]
name = "WmH_22EE"
sum_gen_weights = 300000.0
n_events_raw = 400000
f_neg = 0.11
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let exp_ledger = build_combine_from_ledger(&ledger, &opts).unwrap();
    assert_eq!(exp_ledger.rates_kind, "expected_yield");
    assert_eq!(
        exp_ledger.ledger_sha256.as_deref(),
        Some(ledger.ledger_sha256.as_str())
    );
    assert_rel_close(
        "ledger ggHH expected_yield rate",
        exp_ledger.rates["ggHH_SM"],
        0.03413 * 26_671.7,
        1e-12,
    );
    let card_ledger = export_combine_datacard(&exp_ledger, &opts).unwrap();
    assert!(card_ledger.contains(&format!("# ledger_sha256: {}", ledger.ledger_sha256)));
    assert!(card_ledger.contains("# rates_kind: expected_yield"));
    assert!(card_ledger.contains("0.790000/1.073000"));

    // 2c. Reject `down >= 1.0` (`InvalidUncertainty`) and non-positive rates (`ExportError`).
    let m_bad_down = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "BadDown"
process = "combine-test:down_ge_1"
"#,
    )
    .unwrap();
    let lock_bad_down = build_lock(&m_bad_down, &reg, LockOptions::new())
        .unwrap()
        .lock;
    assert!(matches!(
        build_combine_from_lock(&lock_bad_down, Some(&reg), &CombineOptions::default()),
        Err(XsecError::InvalidUncertainty(_))
    ));

    let m_neg = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NegInt"
process = "combine-test:signed_neg"
"#,
    )
    .unwrap();
    let lock_neg = build_lock(&m_neg, &reg, LockOptions::new()).unwrap().lock;
    assert!(matches!(
        build_combine_from_lock(&lock_neg, Some(&reg), &CombineOptions::default()),
        Err(XsecError::ExportError(_))
    ));
}

// ============================================================================
// 3. hep-fig curve1d contract proofs
// ============================================================================

fn assert_valid_curve1d_bands_and_points(label: &str, v: &Value) {
    let curves = v["curves"]
        .as_array()
        .unwrap_or_else(|| panic!("{label}: missing curves array"));
    assert!(!curves.is_empty(), "{label}: curves must be non-empty");
    let cx = curves[0]["x"].as_array().unwrap();
    let cy = curves[0]["y"].as_array().unwrap();
    assert_eq!(cx.len(), cy.len());
    assert!(cx.len() >= 2);

    let bands = v["bands"]
        .as_array()
        .unwrap_or_else(|| panic!("{label}: missing bands array"));
    assert!(!bands.is_empty(), "{label}: bands must be non-empty");
    assert_eq!(
        bands[0]["label"].as_str(),
        Some("Total theory unc."),
        "{label}: first band must be Total theory unc."
    );
    for band in bands {
        let bx = band["x"].as_array().unwrap();
        let blo = band["y_lo"].as_array().unwrap();
        let bhi = band["y_hi"].as_array().unwrap();
        assert_eq!(bx.len(), cx.len());
        assert_eq!(blo.len(), cx.len());
        assert_eq!(bhi.len(), cx.len());
        for i in 0..cx.len() {
            let y = cy[i].as_f64().unwrap();
            let lo = blo[i].as_f64().unwrap();
            let hi = bhi[i].as_f64().unwrap();
            assert!(
                lo <= y + 1e-12 && y <= hi + 1e-12,
                "{label} band '{}' index {i}: violated monotonicity y_lo ({lo}) <= y ({y}) <= y_hi ({hi})",
                band["label"]
            );
        }
    }

    let points = v["points"]
        .as_array()
        .unwrap_or_else(|| panic!("{label}: missing points array"));
    assert!(!points.is_empty(), "{label}: points must be non-empty");
    let px = points[0]["x"].as_array().unwrap();
    let py = points[0]["values"].as_array().unwrap();
    let plo = points[0]["errors_lo"].as_array().unwrap();
    let phi = points[0]["errors_hi"].as_array().unwrap();
    assert_eq!(px.len(), py.len());
    assert_eq!(px.len(), plo.len());
    assert_eq!(px.len(), phi.len());
    assert!(
        cx.len() > px.len(),
        "{label}: dense curve ({}) should have more points than tabulated nodes ({})",
        cx.len(),
        px.len()
    );
}

#[test]
fn hep_fig_curve1d_process_curves_2d_slice_and_lock_summaries() {
    let mut reg = bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();

    // 3a. Bundled 1D `lhc-higgs-wg@yr4:ggf` (13 TeV, 38 knots, thu + pdf_alphas + total bands).
    let yr4_json = export_fig_process_curve(
        &reg,
        "lhc-higgs-wg@yr4:ggf",
        e13,
        &BTreeMap::new(),
        None,
        &FigOptions::new()
            .with_experiment("cms")
            .with_status("Theory")
            .with_unit(XsecUnit::Pb)
            .with_split_components(true),
    )
    .unwrap();
    let v_yr4: Value = serde_json::from_str(&yr4_json).unwrap();
    assert_valid_curve1d_bands_and_points("yr4 ggf", &v_yr4);
    assert_eq!(v_yr4["x_title"], "m_h [GeV]");
    assert_eq!(v_yr4["y_title"], "#sigma [pb]");
    let yr4_band_labels: Vec<&str> = v_yr4["bands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["label"].as_str().unwrap())
        .collect();
    assert!(yr4_band_labels.contains(&"Total theory unc."));
    assert!(yr4_band_labels.contains(&"Theory (THU) unc."));
    assert!(yr4_band_labels.contains(&"PDF + #alpha_{s} unc."));

    // Verify exact tabulated node error bars match asymmetric total uncertainty at node 0 (m_h = 120 GeV)!
    let yr4_eval0 = reg
        .lookup(
            "lhc-higgs-wg@yr4:ggf",
            e13,
            &BTreeMap::from([("m_h".to_string(), 120.0)]),
        )
        .unwrap();
    let yr4_tot0 = yr4_eval0.eval.unc.total().unwrap();
    let pts_yr4 = &v_yr4["points"][0];
    assert_rel_close(
        "yr4 ggf node0 x",
        pts_yr4["x"][0].as_f64().unwrap(),
        120.0,
        1e-12,
    );
    assert_rel_close(
        "yr4 ggf node0 y",
        pts_yr4["values"][0].as_f64().unwrap(),
        yr4_eval0.eval.xsec.pb(),
        1e-12,
    );
    assert_rel_close(
        "yr4 ggf node0 err_lo",
        pts_yr4["errors_lo"][0].as_f64().unwrap(),
        yr4_eval0.eval.xsec.pb() * yr4_tot0.down,
        1e-12,
    );
    assert_rel_close(
        "yr4 ggf node0 err_hi",
        pts_yr4["errors_hi"][0].as_f64().unwrap(),
        yr4_eval0.eval.xsec.pb() * yr4_tot0.up,
        1e-12,
    );
    // Asymmetric THU (+4.7% / -6.9%) -> errors_lo != errors_hi!
    assert!(pts_yr4["errors_lo"][0].as_f64().unwrap() > pts_yr4["errors_hi"][0].as_f64().unwrap());

    let (yr4_pack, _) = reg.resolve_process("lhc-higgs-wg@yr4:ggf", e13).unwrap();
    let yr4_foot = v_yr4["footnote"].as_str().unwrap();
    assert!(yr4_foot.contains("LHCHXSWG:2016yr4"));
    assert!(yr4_foot.contains("10.23731/CYRM-2017-002"));
    assert!(yr4_foot.contains(&yr4_pack.content_sha256));
    let yr4_extra = v_yr4["extra_lines"].as_array().unwrap();
    assert!(yr4_extra
        .iter()
        .any(|l| l.as_str().unwrap().contains("LHCHXSWG:2016yr4")));

    // 3b. Bundled 13.6 TeV `lhc-higgs-wg@interim-2024:ggf` (split thu + pdf + alphas + total, converted to fb!).
    let int_json = export_fig_process_curve(
        &reg,
        "lhc-higgs-wg@interim-2024:ggf",
        e13p6,
        &BTreeMap::new(),
        None,
        &FigOptions::new()
            .with_unit(XsecUnit::Fb)
            .with_split_components(true),
    )
    .unwrap();
    let v_int: Value = serde_json::from_str(&int_json).unwrap();
    assert_valid_curve1d_bands_and_points("interim ggf fb", &v_int);
    assert_eq!(v_int["y_title"], "#sigma [fb]");
    let int_labels: Vec<&str> = v_int["bands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["label"].as_str().unwrap())
        .collect();
    assert!(int_labels.contains(&"Total theory unc."));
    assert!(int_labels.contains(&"Theory (THU) unc."));
    assert!(int_labels.contains(&"PDF unc."));
    assert!(int_labels.contains(&"#alpha_{s} unc."));
    assert_rel_close(
        "interim ggf node0 in fb",
        v_int["points"][0]["values"][0].as_f64().unwrap(),
        56_110.0,
        1e-12,
    );

    // 3c. Custom 1D PCHIP grid + 2D rectilinear grid slice in one custom pack!
    let custom_grids_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "fig-grids"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "FigGrids:2026"
doi = "10.1000/fig.grids.2026"

[[process]]
id = "pchip_higgs"
sqrt_s_tev = 13.0
cc = "self"
order = { qcd = "n3lo", label = "N3LO PCHIP" }
source = "FigGrids:2026"
unit = "pb"
axes = [{ name = "m_h", unit = "GeV", scale = "linear" }]
interp = "pchip"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m_h", "xsec", "scale_down", "scale_up", "pdf_down", "pdf_up", "alphas_down", "alphas_up"]
points = [
  [120.0, 52.22, 6.9, 4.7, 1.9, 1.9, 2.6, 2.6],
  [123.0, 49.98, 6.8, 4.6, 1.9, 1.9, 2.6, 2.6],
  [125.0, 48.58, 6.7, 4.6, 1.9, 1.9, 2.6, 2.6],
  [127.0, 47.23, 6.7, 4.5, 1.9, 1.9, 2.6, 2.6],
  [130.0, 45.31, 6.6, 4.5, 1.8, 1.8, 2.6, 2.6],
]

[[process]]
id = "stop_2d"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", resum = "nnll", label = "NNLOapprox+NNLL" }
source = "FigGrids:2026"
unit = "fb"
axes = [
  { name = "m_stop", unit = "GeV", scale = "linear" },
  { name = "m_lsp", unit = "GeV", scale = "linear" },
]
interp = "linear"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m_stop", "m_lsp", "xsec", "scale_down", "scale_up", "pdf_down", "pdf_up"]
points = [
  [600.0, 100.0, 220.0, 8.0, 6.0, 4.5, 4.5],
  [600.0, 200.0, 210.0, 8.0, 6.0, 4.5, 4.5],
  [800.0, 100.0,  36.0, 9.0, 7.0, 5.5, 5.5],
  [800.0, 200.0,  34.0, 9.0, 7.0, 5.5, 5.5],
  [1000.0, 100.0,  7.2, 10.0, 8.0, 6.5, 6.5],
  [1000.0, 200.0,  6.8, 10.0, 8.0, 6.5, 6.5],
]
"#,
        |_| None,
    )
    .unwrap();
    let custom_sha = custom_grids_pack.content_sha256.clone();
    reg.mount(custom_grids_pack).unwrap();

    let pchip_json = export_fig_process_curve(
        &reg,
        "fig-grids:pchip_higgs",
        e13,
        &BTreeMap::new(),
        None,
        &FigOptions::default(),
    )
    .unwrap();
    let v_pchip: Value = serde_json::from_str(&pchip_json).unwrap();
    assert_valid_curve1d_bands_and_points("pchip_higgs", &v_pchip);
    assert!(v_pchip["footnote"].as_str().unwrap().contains(&custom_sha));

    let slice_2d_json = export_fig_process_curve(
        &reg,
        "fig-grids:stop_2d",
        e13p6,
        &BTreeMap::from([("m_lsp".to_string(), 150.0)]),
        Some("m_stop"),
        &FigOptions::new().with_unit(XsecUnit::Fb),
    )
    .unwrap();
    let v_2d: Value = serde_json::from_str(&slice_2d_json).unwrap();
    assert_valid_curve1d_bands_and_points("2D rectilinear slice", &v_2d);
    assert_eq!(v_2d["x_title"], "m_stop [GeV]");
    assert_eq!(v_2d["y_title"], "#sigma [fb]");
    assert_eq!(v_2d["points"][0]["x"].as_array().unwrap().len(), 3);
    assert!(v_2d["footnote"]
        .as_str()
        .unwrap()
        .contains("10.1000/fig.grids.2026"));
    assert!(v_2d["footnote"].as_str().unwrap().contains(&custom_sha));
    assert!(v_2d["extra_lines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap().contains("m_lsp = 150")));

    // 3d. `export_fig_lock`: mass-scan lockfile (including off-node m_h = 125.25) AND heterogeneous multi-process lockfile!
    let m_scan = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_124"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 124.0 }
[[sample]]
name = "ggF_125p25"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }
[[sample]]
name = "ggF_126"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 126.0 }
"#,
    )
    .unwrap();
    let lock_scan = build_lock(&m_scan, &reg, LockOptions::new()).unwrap().lock;
    let scan_json = export_fig_lock(&lock_scan, Some(&reg), &FigOptions::default()).unwrap();
    let v_scan: Value = serde_json::from_str(&scan_json).unwrap();
    assert_eq!(v_scan["x_title"], "m_h");
    assert_eq!(v_scan["points"][0]["x"].as_array().unwrap().len(), 3);
    assert_eq!(v_scan["curves"].as_array().unwrap().len(), 1);
    assert!(!v_scan["bands"].as_array().unwrap().is_empty());
    let scan_foot = v_scan["footnote"].as_str().unwrap();
    assert!(scan_foot.contains(&lock_scan.lock_sha256));
    for k in cited_keys(&lock_scan) {
        assert!(
            scan_foot.contains(&k),
            "mass-scan footnote missing cite key {k}"
        );
    }

    let m_het = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22EE"
process = "lhc-top:ttbar"
[[sample]]
name = "ggF_125"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
[[sample]]
name = "VBF_125"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.09 }
"#,
    )
    .unwrap();
    let lock_het = build_lock(&m_het, &reg, LockOptions::new()).unwrap().lock;
    let het_json = export_fig_lock(&lock_het, Some(&reg), &FigOptions::default()).unwrap();
    let v_het: Value = serde_json::from_str(&het_json).unwrap();
    assert_eq!(v_het["x_title"], "Sample index");
    assert_eq!(v_het["points"][0]["x"].as_array().unwrap().len(), 3);
    assert_eq!(v_het["annotations"].as_array().unwrap().len(), 3);
    let het_foot = v_het["footnote"].as_str().unwrap();
    assert!(het_foot.contains(&lock_het.lock_sha256));
    for k in cited_keys(&lock_het) {
        assert!(
            het_foot.contains(&k),
            "heterogeneous footnote missing cite key {k}"
        );
    }
}

// ============================================================================
// 4. Off-node `hep-xsec audit` proof (`audit_table_against_lock_resolved`)
// ============================================================================

#[test]
fn audit_table_against_lock_resolved_matches_off_node_interpolated_sample_and_catches_drift() {
    let reg = bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "ggF_13p6_offnode"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }

[[sample]]
name = "ggF_13_offnode"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.25 }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    assert!(lock.payload.samples["ggF_13p6_offnode"].xsec_pb.is_none());
    assert!(lock.payload.samples["ggF_13_offnode"].xsec_pb.is_none());

    let xsec_13p6 = reg
        .lookup(
            "lhc-higgs-wg@interim-2024:ggf",
            e13p6,
            &BTreeMap::from([("m_h".to_string(), 125.25)]),
        )
        .unwrap()
        .eval
        .xsec
        .pb();
    let xsec_13 = reg
        .lookup(
            "lhc-higgs-wg@yr4:ggf",
            e13,
            &BTreeMap::from([("m_h".to_string(), 125.25)]),
        )
        .unwrap()
        .eval
        .xsec
        .pb();

    // 4a. Exact matching flat CSV audited with `Some(&reg)` -> ALL Match!
    let matching_csv = format!(
        "sample,xsec_pb\nTT_22EE,923.6\nggF_13p6_offnode,{xsec_13p6:.12}\nggF_13_offnode,{xsec_13:.12}\n"
    );
    let rep_ok =
        audit_table_against_lock_resolved(&matching_csv, TableFormat::Csv, &lock, Some(&reg), 1e-6)
            .unwrap();
    assert!(
        !rep_ok.has_mismatches(),
        "expected zero mismatches when off-node samples resolved with registry:\n{}",
        rep_ok.to_text()
    );
    for row in &rep_ok.rows {
        assert_eq!(row.status, TableAuditStatus::Match);
        assert_rel_close(
            &format!("ratio {}", row.name),
            row.ratio.unwrap(),
            1.0,
            1e-10,
        );
    }

    // 4b. Without registry (`None`), deferred off-node samples MUST NOT silently pass as Match!
    let rep_no_reg =
        audit_table_against_lock_resolved(&matching_csv, TableFormat::Csv, &lock, None, 1e-6)
            .unwrap();
    assert!(rep_no_reg.has_mismatches());
    let off_row_no_reg = rep_no_reg
        .rows
        .iter()
        .find(|r| r.name == "ggF_13p6_offnode")
        .unwrap();
    assert_eq!(off_row_no_reg.status, TableAuditStatus::Drift);
    assert!(off_row_no_reg.lock_xsec_pb.is_none());

    // 4c. Perturbed off-node value (+2% drift) caught accurately as Drift with exact ratio!
    let drifted_val = xsec_13p6 * 1.02;
    let drifted_csv = format!(
        "sample,xsec_pb\nTT_22EE,923.6\nggF_13p6_offnode,{drifted_val:.12}\nggF_13_offnode,{xsec_13:.12}\n"
    );
    let rep_drift =
        audit_table_against_lock_resolved(&drifted_csv, TableFormat::Csv, &lock, Some(&reg), 1e-3)
            .unwrap();
    assert!(rep_drift.has_mismatches());
    let row_drift = rep_drift
        .rows
        .iter()
        .find(|r| r.name == "ggF_13p6_offnode")
        .unwrap();
    assert_eq!(row_drift.status, TableAuditStatus::Drift);
    assert_rel_close("drifted ratio", row_drift.ratio.unwrap(), 1.02, 1e-10);
    let row_other_ok = rep_drift
        .rows
        .iter()
        .find(|r| r.name == "ggF_13_offnode")
        .unwrap();
    assert_eq!(row_other_ok.status, TableAuditStatus::Match);
}
