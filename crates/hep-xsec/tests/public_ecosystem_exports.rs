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
    build_combine_from_ledger, build_combine_from_lock, cited_keys, escape_latex, export_bibtex,
    export_combine_datacard, export_combine_json, export_correctionlib_ledger,
    export_correctionlib_lock, export_correctionlib_reweight, export_fig_lock,
    export_fig_process_curve, export_json, export_ledger_csv, export_ledger_json, export_table,
    export_table_resolved, CombineExport, CombineOptions, FigOptions, LatexOptions, LatexRounding,
    LatexTableFormat, NuisancePreset,
};
use hep_xsec::import::{
    audit_table_against_lock, audit_table_against_lock_full, audit_table_against_lock_resolved,
    TableAuditStatus, TableFormat,
};
use hep_xsec::{
    build_ledger, build_lock, bundled_registry, plan_reweight, AnalysisManifest, AsymRel,
    LedgerManifest, LedgerOptions, LockFile, LockOptions, LockPayload, LockedSample, Pack,
    SqrtSGeV, TheoryUnc, TotalRule, UncComponent, XsecError, XsecUnit,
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
dataset = "/TTtoIncl_TuneCP5_13p6TeV/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "TTTo2L2Nu_22EE"
dataset = "/TTto2L2Nu_TuneCP5_13p6TeV/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]

[[sample]]
name = "ggF_offnode_22EE"
dataset = "/GluGluHtoZZ_M-125p25_13p6TeV/Run3Summer22EE/NANOAODSIM"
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
    validate_correction_set_v2(&lock_cset, "xsec_ratio", &["sample", "variation"]);

    let desc = lock_cset["description"].as_str().unwrap();
    assert!(desc.contains(&lock.lock_sha256));
    assert!(!desc.contains('[') && !desc.contains(']'));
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
        "TT_22 xsec_top_ttbar_scale_up",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "xsec_top_ttbar_scale_up"]).unwrap(),
        tt_xsec * (1.0 + tt_unc.components["scale"].up),
        1e-12,
    );
    assert_rel_close(
        "TT_22 xsec_top_ttbar_scale_down",
        eval_correction_v2(
            &lock_cset,
            "xsec_pb",
            &["TT_22", "xsec_top_ttbar_scale_down"],
        )
        .unwrap(),
        tt_xsec * (1.0 - tt_unc.components["scale"].down),
        1e-12,
    );
    assert_rel_close(
        "TT_22 xsec_pdf4lhc21_up",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "xsec_pdf4lhc21_up"]).unwrap(),
        tt_xsec * (1.0 + tt_unc.components["pdf_alphas"].up),
        1e-12,
    );
    assert_rel_close(
        "TT_22 non-applicable ggF THU equals nominal",
        eval_correction_v2(&lock_cset, "xsec_pb", &["TT_22", "xsec_higgs_ggf_thu_up"]).unwrap(),
        tt_xsec,
        1e-12,
    );
    assert_rel_close(
        "TT_22 non-applicable ggF THU ratio equals 1.0",
        eval_correction_v2(
            &lock_cset,
            "xsec_ratio",
            &["TT_22", "xsec_higgs_ggf_thu_up"],
        )
        .unwrap(),
        1.0,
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
        "ggF_offnode_22EE xsec_higgs_ggf_thu_up",
        eval_correction_v2(
            &lock_cset,
            "xsec_pb",
            &["ggF_offnode_22EE", "xsec_higgs_ggf_thu_up"],
        )
        .unwrap(),
        ggf_xsec * (1.0 + ggf_direct.eval.unc.components["thu"].up),
        1e-12,
    );
    assert_rel_close(
        "ggF_offnode_22EE xsec_higgs_ggf_thu_down",
        eval_correction_v2(
            &lock_cset,
            "xsec_pb",
            &["ggF_offnode_22EE", "xsec_higgs_ggf_thu_down"],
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

    // 1b. `export_correctionlib_ledger`: `(sample, variation) -> lumi_weight` + ratio + MC stats!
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
    validate_correction_set_v2(&ledger_cset, "lumi_weight", &["sample", "variation"]);
    validate_correction_set_v2(&ledger_cset, "lumi_weight_ratio", &["sample", "variation"]);
    validate_correction_set_v2(&ledger_cset, "sum_gen_weights", &["sample"]);
    validate_correction_set_v2(&ledger_cset, "n_events_raw", &["sample"]);

    let ldesc = ledger_cset["description"].as_str().unwrap();
    assert!(ldesc.contains(&ledger.ledger_sha256));
    assert!(ldesc.contains(&ledger.payload.lock_sha256));
    assert!(!ldesc.contains('[') && !ldesc.contains(']'));
    for (pack_ed, pref) in &ledger.payload.packs {
        assert!(ldesc.contains(&format!("{pack_ed}={}", pref.sha256)));
    }

    for sname in ["TT_22", "TTTo2L2Nu_22EE", "ggF_offnode_22EE"] {
        let s = &ledger.payload.samples[sname];
        let w = s.lumi_weight.weight();
        let tot = s.unc.as_ref().unwrap().total().unwrap();
        assert_rel_close(
            &format!("ledger {sname} nominal"),
            eval_correction_v2(&ledger_cset, "lumi_weight", &[sname, "nominal"]).unwrap(),
            w,
            1e-12,
        );
        assert_rel_close(
            &format!("ledger {sname} total_up"),
            eval_correction_v2(&ledger_cset, "lumi_weight", &[sname, "total_up"]).unwrap(),
            w * (1.0 + tot.up),
            1e-12,
        );
        assert_rel_close(
            &format!("ledger {sname} total_down"),
            eval_correction_v2(&ledger_cset, "lumi_weight", &[sname, "total_down"]).unwrap(),
            w * (1.0 - tot.down),
            1e-12,
        );
        assert_rel_close(
            &format!("ledger {sname} total_up ratio"),
            eval_correction_v2(&ledger_cset, "lumi_weight_ratio", &[sname, "total_up"]).unwrap(),
            1.0 + tot.up,
            1e-12,
        );
        assert_rel_close(
            &format!("ledger {sname} sum_gen_weights"),
            eval_correction_v2(&ledger_cset, "sum_gen_weights", &[sname]).unwrap(),
            s.sum_gen_weights,
            1e-12,
        );
        assert_rel_close(
            &format!("ledger {sname} n_events_raw"),
            eval_correction_v2(&ledger_cset, "n_events_raw", &[sname]).unwrap(),
            s.n_events_raw as f64,
            1e-12,
        );
    }

    // 1c. `export_correctionlib_reweight`: refuses `must_reskim` unless `allow_partial = true`.
    let m_v2 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22"
dataset = "/TTtoIncl_TuneCP5_13p6TeV/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "TTTo2L2Nu_22EE"
dataset = "/TTto2L2Nu_TuneCP5_13p6TeV/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = [{ value = 0.330, source = "UpdatedBR" }, { value = 0.330, source = "UpdatedBR" }]

[[sample]]
name = "ggF_offnode_22EE"
dataset = "/GluGluHtoZZ_M-125p25_13p6TeV/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }
"#,
    )
    .unwrap();
    let lock_v2 = build_lock(&m_v2, &reg, LockOptions::new()).unwrap().lock;
    let plan = plan_reweight(&lock, &lock_v2, Some(&reg)).unwrap();
    assert!(plan.payload.any_must_reskim);
    assert_eq!(
        plan.payload.blocked_samples,
        vec!["ggF_offnode_22EE".to_string()]
    );

    assert!(matches!(
        export_correctionlib_reweight(&plan, false),
        Err(XsecError::ReweightBlocked { count: 1, .. })
    ));

    let rw_cset_str = export_correctionlib_reweight(&plan, true).unwrap();
    let rw_cset: Value = serde_json::from_str(&rw_cset_str).unwrap();
    validate_correction_set_v2(&rw_cset, "reweight_lock_xsec", &["sample"]);
    let rw_desc = rw_cset["description"].as_str().unwrap();
    assert!(rw_desc.contains(&plan.plan_sha256));
    assert!(rw_desc.contains(&plan.payload.old_sha256));
    assert!(rw_desc.contains(&plan.payload.new_sha256));
    assert!(rw_desc.contains("(PARTIAL:"));
    assert!(!rw_desc.contains('[') && !rw_desc.contains(']'));
    assert_rel_close(
        "reweight TT_22 scale_factor",
        eval_correction_v2(&rw_cset, "reweight_lock_xsec", &["TT_22"]).unwrap(),
        1.0,
        1e-12,
    );
    assert_rel_close(
        "reweight TTTo2L2Nu_22EE scale_factor",
        eval_correction_v2(&rw_cset, "reweight_lock_xsec", &["TTTo2L2Nu_22EE"]).unwrap(),
        plan.payload.entries["TTTo2L2Nu_22EE"].scale_factor.unwrap(),
        1e-12,
    );
    assert!(eval_correction_v2(&rw_cset, "reweight_lock_xsec", &["ggF_offnode_22EE"]).is_err());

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
    assert!(yr4_foot.contains(&yr4_pack.content_sha256[..12]));
    assert!(!yr4_foot.contains(&yr4_pack.content_sha256));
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
    assert!(v_pchip["footnote"]
        .as_str()
        .unwrap()
        .contains(&custom_sha[..12]));
    assert!(!v_pchip["footnote"].as_str().unwrap().contains(&custom_sha));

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
    assert!(v_2d["footnote"]
        .as_str()
        .unwrap()
        .contains(&custom_sha[..12]));
    assert!(!v_2d["footnote"].as_str().unwrap().contains(&custom_sha));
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
    assert!(scan_foot.contains(&lock_scan.lock_sha256[..12]));
    assert!(!scan_foot.contains(&lock_scan.lock_sha256));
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
    assert!(het_foot.contains(&lock_het.lock_sha256[..12]));
    assert!(!het_foot.contains(&lock_het.lock_sha256));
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

// ============================================================================
// 5. Wave 2 Physics & Security Audit Regressions (B1, M1, M2, M3, M6, M7, m3-m6)
// ============================================================================

fn make_synthetic_locked_sample(
    name: &str,
    process: Option<&str>,
    sqrt_s_gev: u32,
    params: BTreeMap<String, f64>,
    xsec_pb: f64,
    signed: bool,
    unc: Option<TheoryUnc>,
) -> LockedSample {
    serde_json::from_value(serde_json::json!({
        "name": name,
        "sqrt_s_gev": sqrt_s_gev,
        "process": process,
        "exact_node": true,
        "signed": signed,
        "params": params,
        "xsec_pb": xsec_pb,
        "unc": unc,
        "overridden": false,
        "refs": ["Audit:2026"],
    }))
    .unwrap()
}

fn make_lock_from_samples(samples: Vec<LockedSample>) -> LockFile {
    let mut map = BTreeMap::new();
    for s in samples {
        map.insert(s.name.clone(), s);
    }
    let payload: LockPayload = serde_json::from_value(serde_json::json!({
        "schema": "xsec-lock/0",
        "packs": {},
        "samples": map,
        "sources": {},
        "suppressed_lints": [],
    }))
    .unwrap();
    LockFile::from_payload(payload).unwrap()
}

#[test]
fn b1_combine_preserves_bbh_given_total_and_linear_envelope_rules() {
    let mut reg = bundled_registry().unwrap();

    // 1. Bundled `lhc-higgs-wg@yr4:bbh` (m_h=125.09: Given -23.9%/+20.1%, empty components)
    //    multiplied by `lhc-higgs-wg:br_h_to_bb` (Given -1.73%/+1.70%, components {thu, pu_mq, pu_alphas})
    //    MUST preserve the full combined total (-23.96%/+20.17%), NEVER dropping bbH to ~1.26%!
    let manifest_bbh = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0

[[sample]]
name = "bbH_bb"
process = "lhc-higgs-wg@yr4:bbh"
params = { m_h = 125.09 }
br = ["lhc-higgs-wg:br_h_to_bb"]
"#,
    )
    .unwrap();
    let lock_bbh = build_lock(&manifest_bbh, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let exp_bbh =
        build_combine_from_lock(&lock_bbh, Some(&reg), &CombineOptions::default()).unwrap();

    let bbh_nuis: Vec<_> = exp_bbh
        .nuisances
        .iter()
        .filter(|n| n.effects.contains_key("bbH_bb"))
        .collect();
    assert!(
        bbh_nuis.len() == 1 || bbh_nuis.len() == 2,
        "bbH + br_h_to_bb must emit 1 merged or 2 labelled factor nuisances, got {bbh_nuis:?}"
    );
    if bbh_nuis.len() == 2 {
        let names: BTreeSet<&str> = bbh_nuis.iter().map(|n| n.name.as_str()).collect();
        assert!(names.contains("xsec_lhc_higgs_wg_bbh_anchor"));
        assert!(names.contains("xsec_lhc_higgs_wg_br_h_to_bb"));
    }
    let expected_dn = (0.239_f64 * 0.239 + 0.0173 * 0.0173).sqrt();
    let expected_up = (0.201_f64 * 0.201 + 0.0170 * 0.0170).sqrt();
    let quad_dn = bbh_nuis
        .iter()
        .map(|n| {
            let d = 1.0 - n.effects["bbH_bb"].0;
            d * d
        })
        .sum::<f64>()
        .sqrt();
    let quad_up = bbh_nuis
        .iter()
        .map(|n| {
            let u = n.effects["bbH_bb"].1 - 1.0;
            u * u
        })
        .sum::<f64>()
        .sqrt();
    assert_rel_close("bbH_bb total down", quad_dn, expected_dn, 1e-6);
    assert_rel_close("bbH_bb total up", quad_up, expected_up, 1e-6);
    for n in &bbh_nuis {
        assert_rel_close(
            "bbH_bb pyhf lo matches effect",
            n.pyhf_normsys["bbH_bb"].lo,
            n.effects["bbH_bb"].0,
            1e-12,
        );
        assert_rel_close(
            "bbH_bb pyhf hi matches effect",
            n.pyhf_normsys["bbH_bb"].hi,
            n.effects["bbH_bb"].1,
            1e-12,
        );
    }

    // YR4 br_h_to_bb alone (Given -1.73%/+1.70%, component quadrature only 1.26%) must emit
    // 1 combined lnN (-1.73%/+1.70%), NOT quadrature 1.26%!
    let (_, br_bb) = reg.resolve_br("lhc-higgs-wg:br_h_to_bb").unwrap();
    let (_, br_bb_unc) = br_bb
        .evaluate(&BTreeMap::from([("m_h".to_string(), 125.09)]))
        .unwrap();
    let lock_br_only = make_lock_from_samples(vec![make_synthetic_locked_sample(
        "BR_Hbb_only",
        None,
        13000,
        BTreeMap::new(),
        1.0,
        false,
        Some(br_bb_unc),
    )]);
    let exp_br = build_combine_from_lock(&lock_br_only, None, &CombineOptions::default()).unwrap();
    assert_eq!(exp_br.nuisances.len(), 1);
    assert_rel_close(
        "br_h_to_bb k_down",
        exp_br.nuisances[0].effects["BR_Hbb_only"].0,
        1.0 - 0.0173,
        1e-6,
    );
    assert_rel_close(
        "br_h_to_bb k_up",
        exp_br.nuisances[0].effects["BR_Hbb_only"].1,
        1.0 + 0.0170,
        1e-6,
    );

    // 2. TotalRule::Linear (`ggHH`: scale -5%/+2.2% + m_top -18%/+4% = -23.0%/+6.2%)
    //    MUST emit ONE combined lnN (0.770, 1.062), NOT two independent quadrature nuisances!
    let linear_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "b1-rules"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "B1:2026"
arxiv = "2601.11111"

[[process]]
id = "gghh_linear"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO FTapprox" }
source = "B1:2026"
unit = "fb"
value = 34.13
[process.unc]
kind = "rel_percent"
total_rule = "linear"
scale = { down = 5.0, up = 2.2, correlation = "hh_scale" }
m_top = { down = 18.0, up = 4.0, correlation = "hh_mtop" }

[[process]]
id = "env_proc"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "B1:2026"
unit = "pb"
value = 2.0
[process.unc]
kind = "rel_percent"
total_rule = "envelope"
scale = { down = 10.0, up = 8.0 }
extra = { alt = { down = 25.0, up = 15.0 } }

[[process]]
id = "linear_shared_tag_a"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "B1:2026"
unit = "fb"
value = 10.0
[process.unc]
kind = "rel_percent"
total_rule = "linear"
scale = { down = 5.0, up = 2.0, correlation = "shared_hh_lin" }
m_top = { down = 15.0, up = 3.0, correlation = "shared_hh_lin" }

[[process]]
id = "linear_shared_tag_b"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "B1:2026"
unit = "fb"
value = 20.0
[process.unc]
kind = "rel_percent"
total_rule = "linear"
scale = { down = 4.0, up = 1.0, correlation = "shared_hh_lin" }
m_top = { down = 10.0, up = 2.0, correlation = "shared_hh_lin" }
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(linear_pack).unwrap();

    let m_lin = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggHH_Lin"
campaign = "Summer22"
process = "b1-rules:gghh_linear"

[[sample]]
name = "ggHH_Lin_22EE"
campaign = "Summer22EE"
process = "b1-rules:gghh_linear"

[[sample]]
name = "EnvSample"
process = "b1-rules:env_proc"
"#,
    )
    .unwrap();
    let lock_lin = build_lock(&m_lin, &reg, LockOptions::new()).unwrap().lock;
    let exp_lin =
        build_combine_from_lock(&lock_lin, Some(&reg), &CombineOptions::default()).unwrap();

    // ggHH Linear across two eras correlates via implicit pack key `b1-rules:gghh_linear/total`!
    let hh_nuis: Vec<_> = exp_lin
        .nuisances
        .iter()
        .filter(|n| n.effects.contains_key("ggHH_Lin"))
        .collect();
    assert_eq!(hh_nuis.len(), 1);
    assert_eq!(hh_nuis[0].name, "xsec_b1_rules_gghh_linear_total");
    assert_eq!(
        hh_nuis[0].correlation_tag.as_deref(),
        Some("b1-rules:gghh_linear/total")
    );
    assert_eq!(hh_nuis[0].effects.len(), 2);
    assert_rel_close(
        "ggHH Linear k_down",
        hh_nuis[0].effects["ggHH_Lin"].0,
        0.770,
        1e-12,
    );
    assert_rel_close(
        "ggHH Linear k_up",
        hh_nuis[0].effects["ggHH_Lin"].1,
        1.062,
        1e-12,
    );
    assert_rel_close(
        "ggHH Linear 22EE k_down",
        hh_nuis[0].effects["ggHH_Lin_22EE"].0,
        0.770,
        1e-12,
    );

    // Envelope: single combined lnN (0.750, 1.150) with implicit pack key `b1-rules:env_proc/total`.
    let env_nuis: Vec<_> = exp_lin
        .nuisances
        .iter()
        .filter(|n| n.effects.contains_key("EnvSample"))
        .collect();
    assert_eq!(env_nuis.len(), 1);
    assert_eq!(env_nuis[0].name, "xsec_b1_rules_env_proc_total");
    assert_rel_close(
        "Env k_down",
        env_nuis[0].effects["EnvSample"].0,
        0.750,
        1e-12,
    );
    assert_rel_close("Env k_up", env_nuis[0].effects["EnvSample"].1, 1.150, 1e-12);
}

#[test]
fn m1_and_m3_combine_nuisance_collisions_kappa_underflow_and_signal_typos() {
    // M1a: Untagged "A-1" and "A_1" MUST NOT merge, and untagged components "b-c" and "b_c" MUST NOT merge.
    let u_a1 = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([("scale".into(), UncComponent::new(0.05, 0.05, None).unwrap())]),
    )
    .unwrap();
    let u_a2 = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([
            ("scale".into(), UncComponent::new(0.07, 0.07, None).unwrap()),
            ("b-c".into(), UncComponent::new(0.02, 0.02, None).unwrap()),
            ("b_c".into(), UncComponent::new(0.03, 0.03, None).unwrap()),
        ]),
    )
    .unwrap();
    // M1b: Untagged sample "A" claims "xsec_A_scale"; tagged "B" and "C" with tag "A_scale"
    // MUST stay correlated in ONE nuisance (never decorrelated into _2 and _3!).
    let u_a = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([("scale".into(), UncComponent::new(0.04, 0.04, None).unwrap())]),
    )
    .unwrap();
    let u_b = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([(
            "scale".into(),
            UncComponent::new(0.08, 0.06, Some("A_scale".into())).unwrap(),
        )]),
    )
    .unwrap();
    let u_c = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([(
            "scale".into(),
            UncComponent::new(0.10, 0.09, Some("A_scale".into())).unwrap(),
        )]),
    )
    .unwrap();

    let lock = make_lock_from_samples(vec![
        make_synthetic_locked_sample("A", None, 13600, BTreeMap::new(), 10.0, false, Some(u_a)),
        make_synthetic_locked_sample("A-1", None, 13600, BTreeMap::new(), 10.0, false, Some(u_a1)),
        make_synthetic_locked_sample("A_1", None, 13600, BTreeMap::new(), 10.0, false, Some(u_a2)),
        make_synthetic_locked_sample("B", None, 13600, BTreeMap::new(), 10.0, false, Some(u_b)),
        make_synthetic_locked_sample("C", None, 13600, BTreeMap::new(), 10.0, false, Some(u_c)),
    ]);

    let exp = build_combine_from_lock(&lock, None, &CombineOptions::default()).unwrap();

    // Untagged "A-1" and "A_1" each own their own single-sample scale nuisance.
    let a1_scale: Vec<_> = exp
        .nuisances
        .iter()
        .filter(|n| n.effects.contains_key("A-1"))
        .collect();
    let a2_nuis: Vec<_> = exp
        .nuisances
        .iter()
        .filter(|n| n.effects.contains_key("A_1"))
        .collect();
    assert_eq!(a1_scale.len(), 1);
    assert_eq!(
        a1_scale[0].effects.len(),
        1,
        "untagged A-1 must not merge with A_1"
    );
    assert_eq!(
        a2_nuis.len(),
        3,
        "untagged A_1 must have 3 separate nuisances (scale, b-c, b_c), got {a2_nuis:?}"
    );
    for n in &a2_nuis {
        assert_eq!(n.effects.len(), 1);
    }

    // Tagged "B" and "C" share ONE correlated nuisance separate from untagged "A"!
    let corr_bc: Vec<_> = exp
        .nuisances
        .iter()
        .filter(|n| n.correlation_tag.as_deref() == Some("A_scale"))
        .collect();
    assert_eq!(
        corr_bc.len(),
        1,
        "tagged B and C must stay correlated in one nuisance, got {corr_bc:?}"
    );
    assert_eq!(corr_bc[0].effects.len(), 2);
    assert!(corr_bc[0].effects.contains_key("B") && corr_bc[0].effects.contains_key("C"));
    assert!(!corr_bc[0].effects.contains_key("A"));

    // m3a: Typo in opts.signal_processes MUST error even when another signal matches!
    let typo_opts = CombineOptions::new().with_signal_processes(vec!["A".into(), "A_typo".into()]);
    assert!(matches!(
        export_combine_datacard(&exp, &typo_opts),
        Err(XsecError::ExportError(_))
    ));

    // m3b: down in (0.9999995, 1.0) -> kappa_down < 1e-6 MUST be rejected instead of emitting "0.000000/...".
    let u_tiny_kd = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([(
            "scale".into(),
            UncComponent::new(0.9999996, 0.10, None).unwrap(),
        )]),
    )
    .unwrap();
    let lock_kd = make_lock_from_samples(vec![make_synthetic_locked_sample(
        "TinyKd",
        None,
        13600,
        BTreeMap::new(),
        10.0,
        false,
        Some(u_tiny_kd),
    )]);
    let exp_kd = build_combine_from_lock(&lock_kd, None, &CombineOptions::default()).unwrap();
    assert!(matches!(
        export_combine_datacard(
            &exp_kd,
            &CombineOptions::new().with_signal_processes(vec!["TinyKd".into()])
        ),
        Err(XsecError::InvalidUncertainty(_))
    ));
}

#[test]
fn m2_m3_m4_hep_fig_signed_error_bars_continuous_guards_and_tiny_band_floor() {
    let reg = bundled_registry().unwrap();

    // M2: Negative signed cross sections must have matching PointsLayer error bars and BandLayer bounds!
    let u_asym = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([("scale".into(), UncComponent::new(0.20, 0.05, None).unwrap())]),
    )
    .unwrap();
    let lock_signed = make_lock_from_samples(vec![
        make_synthetic_locked_sample(
            "Int_100",
            Some("test:int@1.0"),
            13600,
            BTreeMap::from([("m".into(), 100.0)]),
            -10.0,
            true,
            Some(u_asym.clone()),
        ),
        make_synthetic_locked_sample(
            "Int_200",
            Some("test:int@1.0"),
            13600,
            BTreeMap::from([("m".into(), 200.0)]),
            -20.0,
            true,
            Some(u_asym),
        ),
    ]);
    let fig_signed = export_fig_lock(&lock_signed, None, &FigOptions::default()).unwrap();
    let vs: Value = serde_json::from_str(&fig_signed).unwrap();
    assert_eq!(vs["x_title"], "m");
    // For y = -10.0 with down=0.20, up=0.05: band = [-10.5, -8.0] -> err_lo = 0.5, err_hi = 2.0!
    let band_lo0 = vs["bands"][0]["y_lo"][0].as_f64().unwrap();
    let band_hi0 = vs["bands"][0]["y_hi"][0].as_f64().unwrap();
    let pt_y0 = vs["points"][0]["values"][0].as_f64().unwrap();
    let pt_elo0 = vs["points"][0]["errors_lo"][0].as_f64().unwrap();
    let pt_ehi0 = vs["points"][0]["errors_hi"][0].as_f64().unwrap();
    assert_rel_close("signed band y_lo", band_lo0, -10.5, 1e-12);
    assert_rel_close("signed band y_hi", band_hi0, -8.0, 1e-12);
    assert_rel_close(
        "signed point lower matches band",
        pt_y0 - pt_elo0,
        band_lo0,
        1e-12,
    );
    assert_rel_close(
        "signed point upper matches band",
        pt_y0 + pt_ehi0,
        band_hi0,
        1e-12,
    );
    assert_rel_close("signed point err_lo", pt_elo0, 0.5, 1e-12);
    assert_rel_close("signed point err_hi", pt_ehi0, 2.0, 1e-12);

    // M3a: Mixed processes (`ggf` + `vbf`) with varying `m_h` MUST fall back to discrete points!
    let m_mixed_proc = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_125"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
[[sample]]
name = "VBF_125p09"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.09 }
"#,
    )
    .unwrap();
    let lock_mp = build_lock(&m_mixed_proc, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let v_mp: Value = serde_json::from_str(
        &export_fig_lock(&lock_mp, Some(&reg), &FigOptions::default()).unwrap(),
    )
    .unwrap();
    assert_eq!(v_mp["x_title"], "Sample index");
    assert!(v_mp.get("curves").is_none());
    assert!(v_mp.get("bands").is_none());

    // M3b: Mixed `sqrt_s` with varying `m_h` MUST fall back to discrete points!
    let m_mixed_e = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[[sample]]
name = "ggF_13"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.0 }
[[sample]]
name = "ggF_13p6"
sqrt_s_tev = 13.6
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 126.0 }
"#,
    )
    .unwrap();
    let lock_me = build_lock(&m_mixed_e, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let v_me: Value = serde_json::from_str(
        &export_fig_lock(&lock_me, Some(&reg), &FigOptions::default()).unwrap(),
    )
    .unwrap();
    assert_eq!(v_me["x_title"], "Sample index");
    assert!(v_me.get("curves").is_none());
    assert!(v_me.get("bands").is_none());

    // M3c: Duplicate x coordinates MUST fall back to discrete points!
    let m_dup_x = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_125_a"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
[[sample]]
name = "ggF_125_b"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
[[sample]]
name = "ggF_126"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 126.0 }
"#,
    )
    .unwrap();
    let lock_dup = build_lock(&m_dup_x, &reg, LockOptions::new()).unwrap().lock;
    let v_dup: Value = serde_json::from_str(
        &export_fig_lock(&lock_dup, Some(&reg), &FigOptions::default()).unwrap(),
    )
    .unwrap();
    assert_eq!(v_dup["x_title"], "Sample index");
    assert!(v_dup.get("curves").is_none());

    // M3d: Same canonical process across editions at distinct sqrt_s with same m_h IS continuous!
    let m_escan = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[[sample]]
name = "ggF_13"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.09 }
[[sample]]
name = "ggF_13p6"
sqrt_s_tev = 13.6
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
"#,
    )
    .unwrap();
    let lock_escan = build_lock(&m_escan, &reg, LockOptions::new()).unwrap().lock;
    let v_escan: Value = serde_json::from_str(
        &export_fig_lock(&lock_escan, Some(&reg), &FigOptions::default()).unwrap(),
    )
    .unwrap();
    assert_eq!(v_escan["x_title"], "#sqrt{s} [TeV]");
    assert_eq!(v_escan["curves"].as_array().unwrap().len(), 1);

    // m4: Ultra-tiny positive cross section (< 1e-30) with down >= 1.0 under log_y still keeps 0 < y_lo <= y!
    let u_big = TheoryUnc::new(
        TotalRule::Given,
        Some(AsymRel::new(1.5, 0.5).unwrap()),
        BTreeMap::new(),
    )
    .unwrap();
    let lock_tiny = make_lock_from_samples(vec![
        make_synthetic_locked_sample(
            "Tiny_1",
            Some("test:tiny@1.0"),
            13600,
            BTreeMap::from([("m".into(), 1.0)]),
            1.0e-35,
            false,
            Some(u_big.clone()),
        ),
        make_synthetic_locked_sample(
            "Tiny_2",
            Some("test:tiny@1.0"),
            13600,
            BTreeMap::from([("m".into(), 2.0)]),
            2.0e-35,
            false,
            Some(u_big),
        ),
    ]);
    let v_tiny: Value = serde_json::from_str(
        &export_fig_lock(&lock_tiny, None, &FigOptions::new().with_log_y(true)).unwrap(),
    )
    .unwrap();
    let lo0 = v_tiny["bands"][0]["y_lo"][0].as_f64().unwrap();
    let y0 = v_tiny["curves"][0]["y"][0].as_f64().unwrap();
    assert!(lo0 > 0.0 && lo0 <= y0, "expected 0 < {lo0} <= {y0}");
}

#[test]
fn m6_audit_accepts_signed_negative_and_zero_interference_samples() {
    let lock = make_lock_from_samples(vec![
        make_synthetic_locked_sample("Interf_Neg", None, 13600, BTreeMap::new(), -2.5, true, None),
        make_synthetic_locked_sample("Interf_Zero", None, 13600, BTreeMap::new(), 0.0, true, None),
        make_synthetic_locked_sample("Pos_Sig", None, 13600, BTreeMap::new(), 10.0, false, None),
    ]);

    // Round-trip via export_json -> audit_table_against_lock_resolved: ALL Match!
    let exported_json = export_json(&lock).unwrap();
    let rep_json =
        audit_table_against_lock_resolved(&exported_json, TableFormat::Json, &lock, None, 1e-6)
            .unwrap();
    assert!(
        !rep_json.has_mismatches(),
        "expected Match for exported signed lock:\n{}",
        rep_json.to_text()
    );
    let neg_row = rep_json
        .rows
        .iter()
        .find(|r| r.name == "Interf_Neg")
        .unwrap();
    assert_eq!(neg_row.status, TableAuditStatus::Match);
    assert_rel_close("neg ratio", neg_row.ratio.unwrap(), 1.0, 1e-12);
    let zero_row = rep_json
        .rows
        .iter()
        .find(|r| r.name == "Interf_Zero")
        .unwrap();
    assert_eq!(zero_row.status, TableAuditStatus::Match);
    assert!(zero_row.ratio.is_none());

    // Sign flip on signed sample -> Drift; negative on non-signed sample -> InvalidTableValue!
    let bad_csv = "sample,xsec_pb\nInterf_Neg,2.5\nInterf_Zero,0.0\nPos_Sig,-10.0\n";
    let rep_bad =
        audit_table_against_lock_resolved(bad_csv, TableFormat::Csv, &lock, None, 1e-6).unwrap();
    let r_neg = rep_bad
        .rows
        .iter()
        .find(|r| r.name == "Interf_Neg")
        .unwrap();
    assert_eq!(r_neg.status, TableAuditStatus::Drift);
    assert_rel_close("sign flip ratio", r_neg.ratio.unwrap(), -1.0, 1e-12);
    let r_pos = rep_bad.rows.iter().find(|r| r.name == "Pos_Sig").unwrap();
    assert_eq!(r_pos.status, TableAuditStatus::InvalidTableValue);
}

#[test]
fn m7_exporters_and_audit_reject_tampered_in_memory_lock_and_ledger_hashes() {
    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22EE]
lumi = 26.67
unit = "inv_fb"
[[sample]]
name = "TT_22EE"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // Tamper in-memory lock.payload without recomputing lock_sha256.
    let mut bad_lock = lock.clone();
    bad_lock.payload.samples.get_mut("TT_22EE").unwrap().xsec_pb = Some(123.4);

    assert!(matches!(
        export_correctionlib_lock(&bad_lock, None),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        build_combine_from_lock(&bad_lock, None, &CombineOptions::default()),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        export_fig_lock(&bad_lock, None, &FigOptions::default()),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        export_table(&bad_lock, &LatexOptions::default()),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        export_table_resolved(&bad_lock, None, &LatexOptions::default()),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        audit_table_against_lock(
            "sample,xsec_pb\nTT_22EE,123.4\n",
            TableFormat::Csv,
            &bad_lock,
            1e-6
        ),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        audit_table_against_lock_resolved(
            "sample,xsec_pb\nTT_22EE,123.4\n",
            TableFormat::Csv,
            &bad_lock,
            None,
            1e-6
        ),
        Err(XsecError::InvalidLock(_))
    ));

    // Tamper in-memory ledger.payload without recomputing ledger_sha256.
    let mut bad_ledger = ledger.clone();
    bad_ledger
        .payload
        .samples
        .get_mut("TT_22EE")
        .unwrap()
        .expected_yield = 42.0;

    assert!(matches!(
        export_correctionlib_ledger(&bad_ledger),
        Err(XsecError::InvalidLedger(_))
    ));
    assert!(matches!(
        build_combine_from_ledger(&bad_ledger, &CombineOptions::default()),
        Err(XsecError::InvalidLedger(_))
    ));
}

#[test]
fn m5_m6_minor_latex_combining_macron_and_correctionlib_shared_tag_and_signed_zero() {
    // m5: Combining macron U+0304 in escape_latex renders safely for pdflatex!
    let esc = escape_latex("t\u{0304} / tt\u{0304} / \u{0304}");
    assert_eq!(
        esc,
        "\\ensuremath{\\bar{t}} / t\\ensuremath{\\bar{t}} / \\ensuremath{\\bar{}}"
    );
    assert!(!esc.contains('\u{0304}'));

    // m6: correctionlib normalizes -0.0 -> 0.0 AND emits combined linear <tag>_up/down
    // alongside disambiguated <tag>_<comp>_up/down for shared-tag components!
    let u_shared = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([
            (
                "scale_a".into(),
                UncComponent::new(0.05, 0.04, Some("shared_tag".into())).unwrap(),
            ),
            (
                "scale_b".into(),
                UncComponent::new(0.02, 0.03, Some("shared_tag".into())).unwrap(),
            ),
        ]),
    )
    .unwrap();
    let u_signed_zero = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([("scale".into(), UncComponent::new(1.0, 0.2, None).unwrap())]),
    )
    .unwrap();
    let lock = make_lock_from_samples(vec![
        make_synthetic_locked_sample(
            "SharedTagSample",
            None,
            13600,
            BTreeMap::new(),
            100.0,
            false,
            Some(u_shared),
        ),
        make_synthetic_locked_sample(
            "SignedNegDownOne",
            None,
            13600,
            BTreeMap::new(),
            -5.0,
            true,
            Some(u_signed_zero),
        ),
    ]);
    let cset_str = export_correctionlib_lock(&lock, None).unwrap();
    assert!(
        !cset_str.contains("-0.0"),
        "correctionlib JSON must normalize -0.0 to 0.0:\n{cset_str}"
    );
    let cset: Value = serde_json::from_str(&cset_str).unwrap();
    validate_correction_set_v2(&cset, "xsec_pb", &["sample", "variation"]);

    // Uniform non-ragged `xsec_*` keys match Combine 1-for-1 across BOTH samples!
    assert_rel_close(
        "xsec_shared_tag_up",
        eval_correction_v2(&cset, "xsec_pb", &["SharedTagSample", "xsec_shared_tag_up"]).unwrap(),
        107.0,
        1e-12,
    );
    assert_rel_close(
        "xsec_shared_tag_down",
        eval_correction_v2(
            &cset,
            "xsec_pb",
            &["SharedTagSample", "xsec_shared_tag_down"],
        )
        .unwrap(),
        93.0,
        1e-12,
    );
    // Non-applicable nuisance on SharedTagSample evaluates to nominal (100.0).
    assert_rel_close(
        "SharedTagSample non-applicable scale equals nominal",
        eval_correction_v2(
            &cset,
            "xsec_pb",
            &["SharedTagSample", "xsec_SignedNegDownOne_scale_up"],
        )
        .unwrap(),
        100.0,
        1e-12,
    );
    let dn_zero = eval_correction_v2(
        &cset,
        "xsec_pb",
        &["SignedNegDownOne", "xsec_SignedNegDownOne_scale_down"],
    )
    .unwrap();
    assert_eq!(dn_zero, 0.0);
    assert!(dn_zero.is_sign_positive());
}

// ============================================================================
// 6. Pre-Tag v0.2.0 Hardening Regressions (B1, B2, M5, M6, M7, M13, M14, fig)
// ============================================================================

#[test]
fn pretag_b1_combine_multi_era_bbh_constructed_br_and_legacy_v010_given() {
    let reg = bundled_registry().unwrap();

    // 1. Bundled `yr4:bbh` across two eras -> single `xsec_lhc_higgs_wg_bbh_total` nuisance spanning both eras!
    let m_bbh = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0

[[sample]]
name = "bbH_2016"
campaign = "UL16"
process = "lhc-higgs-wg@yr4:bbh"
params = { m_h = 125.09 }

[[sample]]
name = "bbH_2018"
campaign = "UL18"
process = "lhc-higgs-wg@yr4:bbh"
params = { m_h = 125.09 }
"#,
    )
    .unwrap();
    let lock_bbh = build_lock(&m_bbh, &reg, LockOptions::new()).unwrap().lock;
    let exp_bbh =
        build_combine_from_lock(&lock_bbh, Some(&reg), &CombineOptions::default()).unwrap();
    assert_eq!(exp_bbh.nuisances.len(), 1);
    let bbh_n = &exp_bbh.nuisances[0];
    assert_eq!(bbh_n.name, "xsec_lhc_higgs_wg_bbh_total");
    assert_eq!(
        bbh_n.correlation_tag.as_deref(),
        Some("lhc-higgs-wg:bbh/total")
    );
    assert_eq!(bbh_n.effects.len(), 2);
    assert_rel_close(
        "bbH_2016 k_down",
        bbh_n.effects["bbH_2016"].0,
        1.0 - 0.239,
        1e-6,
    );
    assert_rel_close(
        "bbH_2016 k_up",
        bbh_n.effects["bbH_2016"].1,
        1.0 + 0.201,
        1e-6,
    );
    assert_rel_close(
        "bbH_2018 k_down",
        bbh_n.effects["bbH_2018"].0,
        1.0 - 0.239,
        1e-6,
    );
    assert_rel_close(
        "bbH_2018 k_up",
        bbh_n.effects["bbH_2018"].1,
        1.0 + 0.201,
        1e-6,
    );

    // 2. Constructed B1 multi-era fixture with `br_w_to_lnu` (2*delta) and `br_h_to_bb`!
    let delta_w = 0.0024554941682013505; // 0.0008 / 0.3258
    let br_w2_unc =
        UncComponent::new(2.0 * delta_w, 2.0 * delta_w, Some("pdg-br:w_to_lnu".into())).unwrap();
    let br_hbb_unc =
        UncComponent::new(0.0173, 0.0170, Some("lhc-higgs-wg:br_h_to_bb".into())).unwrap();

    let tt_unc = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([
            (
                "scale".into(),
                UncComponent::new(0.035, 0.024, Some("top_ttbar_scale".into())).unwrap(),
            ),
            (
                "pdf_alphas".into(),
                UncComponent::new(0.023, 0.023, Some("pdf4lhc21".into())).unwrap(),
            ),
            (
                "m_top".into(),
                UncComponent::new(0.024, 0.025, Some("m_top".into())).unwrap(),
            ),
            ("br_w_to_lnu".into(), br_w2_unc),
        ]),
    )
    .unwrap();
    let ggf_unc = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([
            (
                "thu".into(),
                UncComponent::new(0.067, 0.046, Some("higgs_ggf_thu".into())).unwrap(),
            ),
            ("br_h_to_bb".into(), br_hbb_unc),
        ]),
    )
    .unwrap();

    let b1_lock = make_lock_from_samples(vec![
        make_synthetic_locked_sample(
            "TT_22",
            Some("lhc-top:ttbar@2026.12"),
            13600,
            BTreeMap::new(),
            98.0,
            false,
            Some(tt_unc.clone()),
        ),
        make_synthetic_locked_sample(
            "TT_22EE",
            Some("lhc-top:ttbar@2026.12"),
            13600,
            BTreeMap::new(),
            98.0,
            false,
            Some(tt_unc),
        ),
        make_synthetic_locked_sample(
            "ggF_22",
            Some("lhc-higgs-wg:ggf@yr4"),
            13000,
            BTreeMap::new(),
            28.0,
            false,
            Some(ggf_unc.clone()),
        ),
        make_synthetic_locked_sample(
            "ggF_22EE",
            Some("lhc-higgs-wg:ggf@interim-2024"),
            13600,
            BTreeMap::new(),
            30.0,
            false,
            Some(ggf_unc),
        ),
    ]);

    let exp_b1 = build_combine_from_lock(&b1_lock, None, &CombineOptions::default()).unwrap();
    let w_br_nuis = exp_b1
        .nuisances
        .iter()
        .find(|n| n.name == "xsec_pdg_br_w_to_lnu")
        .expect("single correlated xsec_pdg_br_w_to_lnu nuisance");
    assert_eq!(w_br_nuis.effects.len(), 2);
    assert_rel_close(
        "TT_22 br_w k_down",
        w_br_nuis.effects["TT_22"].0,
        1.0 - 2.0 * delta_w,
        1e-12,
    );
    assert_rel_close(
        "TT_22EE br_w k_up",
        w_br_nuis.effects["TT_22EE"].1,
        1.0 + 2.0 * delta_w,
        1e-12,
    );

    let hbb_br_nuis = exp_b1
        .nuisances
        .iter()
        .find(|n| n.name == "xsec_lhc_higgs_wg_br_h_to_bb")
        .expect("single correlated xsec_lhc_higgs_wg_br_h_to_bb nuisance");
    assert_eq!(hbb_br_nuis.effects.len(), 2);
    assert_rel_close(
        "ggF_22 br_hbb k_down",
        hbb_br_nuis.effects["ggF_22"].0,
        1.0 - 0.0173,
        1e-12,
    );
    assert_rel_close(
        "ggF_22EE br_hbb k_up",
        hbb_br_nuis.effects["ggF_22EE"].1,
        1.0 + 0.0170,
        1e-12,
    );
    assert!(exp_b1.groups["theory_br"].contains(&"xsec_pdg_br_w_to_lnu".to_string()));
    assert!(exp_b1.groups["theory_br"].contains(&"xsec_lhc_higgs_wg_br_h_to_bb".to_string()));

    // 3. Legacy v0.1.0 `Given` fixture (tagged ttbar components + larger given_total from BR^2)
    //    preserves exact nuisance names (`xsec_m_top`, `xsec_pdf4lhc21`, `xsec_top_ttbar_scale`)
    //    AND emits exact quadrature residual!
    let legacy_res = 2.0 * delta_w;
    let legacy_tot_dn =
        (0.035_f64.powi(2) + 0.023_f64.powi(2) + 0.024_f64.powi(2) + legacy_res.powi(2)).sqrt();
    let legacy_tot_up =
        (0.024_f64.powi(2) + 0.023_f64.powi(2) + 0.025_f64.powi(2) + legacy_res.powi(2)).sqrt();
    let legacy_unc = TheoryUnc::new(
        TotalRule::Given,
        Some(AsymRel::new(legacy_tot_dn, legacy_tot_up).unwrap()),
        BTreeMap::from([
            (
                "scale".into(),
                UncComponent::new(0.035, 0.024, Some("top_ttbar_scale".into())).unwrap(),
            ),
            (
                "pdf_alphas".into(),
                UncComponent::new(0.023, 0.023, Some("pdf4lhc21".into())).unwrap(),
            ),
            (
                "m_top".into(),
                UncComponent::new(0.024, 0.025, Some("m_top".into())).unwrap(),
            ),
        ]),
    )
    .unwrap();
    let legacy_lock = make_lock_from_samples(vec![make_synthetic_locked_sample(
        "TT_legacy_v010",
        Some("lhc-top:ttbar@2026.12"),
        13600,
        BTreeMap::new(),
        98.0,
        false,
        Some(legacy_unc),
    )]);
    let exp_leg = build_combine_from_lock(&legacy_lock, None, &CombineOptions::default()).unwrap();
    let leg_names: BTreeSet<&str> = exp_leg.nuisances.iter().map(|n| n.name.as_str()).collect();
    assert!(leg_names.contains("xsec_m_top"));
    assert!(leg_names.contains("xsec_pdf4lhc21"));
    assert!(leg_names.contains("xsec_top_ttbar_scale"));
    assert!(leg_names.contains("xsec_lhc_top_ttbar_residual"));
    let res_n = exp_leg
        .nuisances
        .iter()
        .find(|n| n.name == "xsec_lhc_top_ttbar_residual")
        .unwrap();
    assert_rel_close(
        "legacy residual k_down",
        res_n.effects["TT_legacy_v010"].0,
        1.0 - legacy_res,
        1e-12,
    );
    assert_rel_close(
        "legacy residual k_up",
        res_n.effects["TT_legacy_v010"].1,
        1.0 + legacy_res,
        1e-12,
    );
}

#[test]
fn pretag_b2_export_table_errors_on_offnode_without_registry() {
    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_offnode"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    assert!(lock.payload.samples["ggF_offnode"].xsec_pb.is_none());

    assert!(matches!(
        export_table(&lock, &LatexOptions::default()),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        export_table_resolved(&lock, None, &LatexOptions::default()),
        Err(XsecError::InvalidLock(_))
    ));
    let resolved_tex = export_table_resolved(&lock, Some(&reg), &LatexOptions::default()).unwrap();
    assert!(resolved_tex.contains("ggF\\_offnode"));
    assert!(!resolved_tex.contains(" & -- & "));
}

#[test]
fn pretag_m5_table_exact_roundtrip_digits_without_uncertainty() {
    let lock = make_lock_from_samples(vec![
        make_synthetic_locked_sample("S_DY", None, 13600, BTreeMap::new(), 61526.7, false, None),
        make_synthetic_locked_sample("S_W", None, 13600, BTreeMap::new(), 6345.99, false, None),
        make_synthetic_locked_sample("S_TT", None, 13600, BTreeMap::new(), 831.76, false, None),
        make_synthetic_locked_sample(
            "S_Big",
            None,
            13600,
            BTreeMap::new(),
            123456.789,
            false,
            None,
        ),
    ]);

    let tex = export_table(&lock, &LatexOptions::default()).unwrap();
    for expected in ["$61526.7$", "$6345.99$", "$831.76$", "$123456.789$"] {
        assert!(
            tex.contains(expected),
            "LaTeX missing exact {expected}:\n{tex}"
        );
    }

    let md = export_table(
        &lock,
        &LatexOptions::new().with_format(LatexTableFormat::Markdown),
    )
    .unwrap();
    for expected in ["61526.7", "6345.99", "831.76", "123456.789"] {
        assert!(
            md.contains(expected),
            "Markdown missing exact {expected}:\n{md}"
        );
    }
}

#[test]
fn pretag_m6_correctionlib_uniform_keys_match_combine_and_ledger_stats() {
    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "ggF_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }

[[sample]]
name = "GenOnly_NoUnc"
campaign = "Summer22EE"
generator = { xsec_pb = 42.5, source = "GenXSec", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let cb_lock = build_combine_from_lock(&lock, Some(&reg), &CombineOptions::default()).unwrap();
    let combine_names: BTreeSet<String> =
        cb_lock.nuisances.iter().map(|n| n.name.clone()).collect();

    let clib_lock: Value =
        serde_json::from_str(&export_correctionlib_lock(&lock, Some(&reg)).unwrap()).unwrap();
    validate_correction_set_v2(&clib_lock, "xsec_pb", &["sample", "variation"]);
    validate_correction_set_v2(&clib_lock, "xsec_ratio", &["sample", "variation"]);

    let extract_var_keys = |cset: &Value, cname: &str| -> BTreeMap<String, BTreeSet<String>> {
        let corr = cset["corrections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == cname)
            .unwrap();
        corr["data"]["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let sname = entry["key"].as_str().unwrap().to_string();
                let keys: BTreeSet<String> = entry["value"]["content"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|item| item["key"].as_str().unwrap().to_string())
                    .collect();
                (sname, keys)
            })
            .collect()
    };

    let lock_keys = extract_var_keys(&clib_lock, "xsec_pb");
    let first_keys = lock_keys.values().next().unwrap().clone();
    for (sname, keys) in &lock_keys {
        assert_eq!(
            keys, &first_keys,
            "sample '{sname}' has ragged variation keys vs first sample"
        );
    }
    let clib_nuis_prefixes: BTreeSet<String> = first_keys
        .iter()
        .filter_map(|k| k.strip_suffix("_up"))
        .filter(|&p| p != "total")
        .map(str::to_string)
        .collect();
    assert_eq!(
        clib_nuis_prefixes, combine_names,
        "correctionlib nuisance prefixes must equal Combine nuisance names 1-for-1"
    );

    // GenOnly_NoUnc has every global nuisance filled with nominal (and ratio 1.0)!
    for nuis in &combine_names {
        let up_key = format!("{nuis}_up");
        assert_rel_close(
            "GenOnly_NoUnc abs",
            eval_correction_v2(&clib_lock, "xsec_pb", &["GenOnly_NoUnc", &up_key]).unwrap(),
            42.5,
            1e-12,
        );
        assert_rel_close(
            "GenOnly_NoUnc ratio",
            eval_correction_v2(&clib_lock, "xsec_ratio", &["GenOnly_NoUnc", &up_key]).unwrap(),
            1.0,
            1e-12,
        );
    }

    // Same 1-for-1 invariant on ledger CorrectionSet!
    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"

[[sample]]
name = "TT_22EE"
sum_gen_weights = 10000000.0
n_events_raw = 14000000
f_neg = 0.14

[[sample]]
name = "ggF_22EE"
sum_gen_weights = 2000000.0
n_events_raw = 3000000
f_neg = 0.16

[[sample]]
name = "GenOnly_NoUnc"
sum_gen_weights = 500000.0
n_events_raw = 500000
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let cb_led = build_combine_from_ledger(&ledger, &CombineOptions::default()).unwrap();
    let cb_led_names: BTreeSet<String> = cb_led.nuisances.iter().map(|n| n.name.clone()).collect();
    let clib_led: Value =
        serde_json::from_str(&export_correctionlib_ledger(&ledger).unwrap()).unwrap();
    let led_keys = extract_var_keys(&clib_led, "lumi_weight");
    let first_led_keys = led_keys.values().next().unwrap().clone();
    for (sname, keys) in &led_keys {
        assert_eq!(keys, &first_led_keys, "ledger sample '{sname}' ragged keys");
    }
    let led_prefixes: BTreeSet<String> = first_led_keys
        .iter()
        .filter_map(|k| k.strip_suffix("_up"))
        .filter(|&p| p != "total")
        .map(str::to_string)
        .collect();
    assert_eq!(led_prefixes, cb_led_names);
}

#[test]
fn pretag_m7_combine_requires_signal_emits_header_notes_and_shortest_rates() {
    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.09 }

[[sample]]
name = "ggF_sig"
process = "lhc-higgs-wg@interim-2024:ggf"

[[sample]]
name = "VBF_sig"
process = "lhc-higgs-wg@interim-2024:vbf"

[[sample]]
name = "GenBkg_NoUnc"
generator = { xsec_pb = 61526.7, source = "GenXSec", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let exp = build_combine_from_lock(&lock, Some(&reg), &CombineOptions::default()).unwrap();

    // M7: Empty signal_processes MUST fail with ExportError!
    assert!(matches!(
        export_combine_datacard(&exp, &CombineOptions::default()),
        Err(XsecError::ExportError(_))
    ));

    let opts = CombineOptions::new()
        .with_bin_name("sr_higgs")
        .with_signal_processes(vec!["ggF_sig".into(), "VBF_sig".into()]);
    let card = export_combine_datacard(&exp, &opts).unwrap();
    assert!(card.contains("# Samples without theory uncertainties: GenBkg_NoUnc"));
    assert!(card.contains("pdf4lhc15") && card.contains("r5"));
    assert!(card.contains("61526.7") && !card.contains("61526.700000"));
}

#[test]
fn pretag_m13_latex_unicode_rounding_small_k_bibtex_and_default_article_pdflatex() {
    // 1. Unicode escaping -> 100% pure ASCII!
    let raw = "pp → ℓ⁺ℓ⁻ ⊗ g\u{0303} χ\u{0303}₀₁₂₃₄₅₆₇₈₉ ± αβγδεζηθικλμνξοπρστυφχψω ΓΔΘΛΞΠΣΥΦΨΩ ⁰¹²³⁴⁵⁶⁷⁸⁹ ≤≥≠≈∞↔· ★";
    let esc = escape_latex(raw);
    assert!(esc.is_ascii(), "escape_latex emitted non-ASCII: {esc}");
    assert!(esc.contains("\\ensuremath{\\ell}"));
    assert!(esc.contains("\\ensuremath{\\otimes}"));
    assert!(esc.contains("\\ensuremath{\\tilde{g}}"));
    assert!(esc.contains("\\ensuremath{\\tilde{\\chi}}"));
    assert!(esc.contains("\\ensuremath{{}_{0}}"));
    assert!(esc.contains("\\ensuremath{{}_{9}}"));
    assert!(esc.contains("\\ensuremath{\\leftrightarrow}"));
    assert!(esc.contains("\\texttt{U+2605}"));

    // 2. Build a lock with 1.0 +/- 0.95 (PDG354), small k = 0.00045, small BR < 1e-4,
    //    multi-line caption, and Unicode override/citation!
    let mut s_pdg = make_synthetic_locked_sample(
        "PDG_Edge",
        None,
        13600,
        BTreeMap::new(),
        1.0,
        false,
        Some(
            TheoryUnc::new(
                TotalRule::Given,
                Some(AsymRel::symmetric(0.95).unwrap()),
                BTreeMap::new(),
            )
            .unwrap(),
        ),
    );
    s_pdg.generator_xsec_pb = Some(1.0 / 0.00045);
    s_pdg.implied_k = Some(0.00045);
    s_pdg.factors = Some(
        serde_json::from_value(serde_json::json!({
            "anchor_pb": 1.0 / 3.25e-5,
            "br": 3.25e-5,
            "filter_eff": 1.0,
            "multiplicity": 1.0,
            "k_factor": 1.0,
            "k_ew": 1.0,
        }))
        .unwrap(),
    );
    s_pdg.refs = vec!["Unicode Ref ℓ {brace".into()];

    let lock_edge = make_lock_from_samples(vec![s_pdg]);
    let tex_edge = export_table(
        &lock_edge,
        &LatexOptions::new()
            .with_rounding(LatexRounding::Pdg354)
            .with_longtable(true)
            .with_caption("Line one\n\nLine two with ℓ ⊗ g\u{0303}"),
    )
    .unwrap();
    assert!(
        tex_edge.is_ascii(),
        "LaTeX output must be pure ASCII:\n{tex_edge}"
    );
    assert!(
        tex_edge.starts_with("% Requires: \\usepackage{amsmath,booktabs,siunitx,longtable,url}")
    );
    assert!(
        tex_edge.contains("$1.0 \\pm 1.0$"),
        "expected 1.0 +/- 1.0:\n{tex_edge}"
    );
    assert!(
        tex_edge.contains("$0.00045$"),
        "expected k=0.00045:\n{tex_edge}"
    );
    assert!(!tex_edge.contains("$0.000$"));
    assert!(tex_edge.contains("Line one Line two with \\ensuremath{\\ell}"));

    let md_edge = export_table(
        &lock_edge,
        &LatexOptions::new()
            .with_format(LatexTableFormat::Markdown)
            .with_rounding(LatexRounding::Pdg354),
    )
    .unwrap();
    assert!(md_edge.contains("0.00045"));
    assert!(md_edge.contains("3.25 x 10^-5"));
    assert!(!md_edge.contains("0.000000"));

    let bib_edge = export_bibtex(&lock_edge);
    assert!(bib_edge.is_ascii());
    assert!(bib_edge.contains("\\textbraceleft{}"));
    assert!(bib_edge.contains("title = {{"));

    // 3. Live default-geometry `\documentclass{article}` pdflatex compilation check (0 errors, 0 Overfull \hbox > 10 pt)!
    let pdflatex_bin = ["pdflatex", "/Library/TeX/texbin/pdflatex"]
        .into_iter()
        .find(|bin| {
            std::process::Command::new(bin)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
    if let Some(pdflatex) = pdflatex_bin {
        let reg = bundled_registry().unwrap();
        let manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L2Nu_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSec", matching = "none" }

[[sample]]
name = "ggF_125_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.2, source = "GenXSec", matching = "none" }
"#,
        )
        .unwrap();
        let lock = build_lock(&manifest, &reg, LockOptions::new())
            .unwrap()
            .lock;
        let table_tex = export_table_resolved(
            &lock,
            Some(&reg),
            &LatexOptions::new()
                .with_siunitx(true)
                .with_rounding(LatexRounding::Pdg354)
                .with_caption("Run 3 σ(pp → ℓ⁺ℓ⁻) summary\nwith folded newline"),
        )
        .unwrap();
        let long_tex = export_table_resolved(
            &lock,
            Some(&reg),
            &LatexOptions::new()
                .with_longtable(true)
                .with_siunitx(true)
                .with_rounding(LatexRounding::Pdg354),
        )
        .unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "hep_xsec_m13_default_article_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let doc = format!(
            concat!(
                "\\documentclass{{article}}\n",
                "\\usepackage{{amsmath,booktabs,siunitx,longtable,url}}\n",
                "\\begin{{document}}\n",
                "{}\n",
                "{}\n",
                "\\end{{document}}\n"
            ),
            table_tex, long_tex
        );
        std::fs::write(tmp.join("test.tex"), &doc).unwrap();
        let out = std::process::Command::new(pdflatex)
            .args(["-interaction=nonstopmode", "-halt-on-error", "test.tex"])
            .current_dir(&tmp)
            .output()
            .unwrap();
        let log = std::fs::read_to_string(tmp.join("test.log")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            out.status.success(),
            "default-geometry pdflatex failed:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
        for line in log.lines() {
            if let Some(rest) = line.strip_prefix("Overfull \\hbox (") {
                if let Some(pt_str) = rest.split("pt too wide").next() {
                    if let Ok(pt) = pt_str.trim().parse::<f64>() {
                        assert!(
                            pt <= 10.0,
                            "default-geometry article had Overfull \\hbox > 10 pt ({pt}pt): {line}\nDOC:\n{doc}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn pretag_m14_table_audit_unc_drift_blank_name_and_tol_guards() {
    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22EE"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let tt = &lock.payload.samples["TT_22EE"];
    let tt_xs = tt.xsec_pb.unwrap();
    let tt_tot = tt.unc.as_ref().unwrap().total().unwrap();

    // 1. Matching central + matching unc -> Match!
    let csv_ok = format!(
        "sample,xsec_pb,unc_down_rel,unc_up_rel\nTT_22EE,{tt_xs},{},{}\n",
        tt_tot.down, tt_tot.up
    );
    let rep_ok = audit_table_against_lock_full(
        &csv_ok,
        TableFormat::Csv,
        &lock,
        Some(&reg),
        1e-6,
        Some(1e-2),
    )
    .unwrap();
    assert!(!rep_ok.has_failures());
    assert_eq!(rep_ok.rows[0].status, TableAuditStatus::Match);
    assert!(!rep_ok
        .format_text()
        .contains("contains no uncertainty columns"));

    // 2. Matching central + drifted unc -> UncDrift and has_failures() == true!
    let csv_unc_drift = format!(
        "sample,xsec_pb,unc_down_rel,unc_up_rel\nTT_22EE,{tt_xs},{},{}\n",
        tt_tot.down * 1.25,
        tt_tot.up
    );
    let rep_drift = audit_table_against_lock_full(
        &csv_unc_drift,
        TableFormat::Csv,
        &lock,
        Some(&reg),
        1e-6,
        Some(1e-2),
    )
    .unwrap();
    assert!(rep_drift.has_failures());
    assert!(rep_drift.has_mismatches());
    assert_eq!(rep_drift.rows[0].status, TableAuditStatus::UncDrift);
    assert!(rep_drift.format_text().contains("UNC_DRIFT"));

    // 3. Table with no unc columns emits explicit note in format_text()!
    let csv_no_unc = format!("sample,xsec_pb\nTT_22EE,{tt_xs}\n");
    let rep_no_unc =
        audit_table_against_lock_full(&csv_no_unc, TableFormat::Csv, &lock, None, 1e-6, None)
            .unwrap();
    assert!(!rep_no_unc.has_failures());
    assert!(rep_no_unc
        .format_text()
        .contains("Note: table contains no uncertainty columns; uncertainties were not audited."));

    // 4. Blank sample name row rejected (not silently skipped)!
    let csv_blank = format!("sample,xsec_pb\nTT_22EE,{tt_xs}\n,123.4\n");
    assert!(
        audit_table_against_lock_full(&csv_blank, TableFormat::Csv, &lock, None, 1e-6, None)
            .is_err()
    );

    let json_blank = r#"{ "": 123.4 }"#;
    assert!(
        audit_table_against_lock_full(json_blank, TableFormat::Json, &lock, None, 1e-6, None)
            .is_err()
    );

    // 5. rel_tol >= 1.0 or unc_rel_tol >= 1.0 rejected with InvalidValue!
    assert!(matches!(
        audit_table_against_lock_full(&csv_no_unc, TableFormat::Csv, &lock, None, 1.0, None),
        Err(XsecError::InvalidValue {
            field: "rel_tol",
            ..
        })
    ));
    assert!(matches!(
        audit_table_against_lock_full(&csv_no_unc, TableFormat::Csv, &lock, None, 1e-4, Some(1.0)),
        Err(XsecError::InvalidValue {
            field: "unc_rel_tol",
            ..
        })
    ));
}

#[test]
fn pretag_fig_discrete_points_only_short_sha_ranges_ratio_pad_and_log_floor() {
    let mut reg = bundled_registry().unwrap();
    let disc_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "fig-disc"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "FigDisc:2026"
doi = "10.1000/fig.disc"

[[process]]
id = "none_grid"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "FigDisc:2026"
unit = "pb"
axes = [{ name = "m_x", unit = "GeV", scale = "linear" }]
interp = "none"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m_x", "xsec", "scale_down", "scale_up"]
points = [
  [100.0, 10.0, 10.0, 12.0],
  [200.0,  2.5, 11.0, 13.0],
  [300.0,  0.8, 12.0, 14.0],
]
"#,
        |_| None,
    )
    .unwrap();
    let disc_sha = disc_pack.content_sha256.clone();
    reg.mount(disc_pack).unwrap();

    // 1. `interp = "none"` emits discrete points ONLY (no connecting curves or bands)!
    let opts = FigOptions::new()
        .with_x_range(50.0, 350.0)
        .with_y_range(0.1, 20.0)
        .with_ratio_pad(true);
    let json_disc = export_fig_process_curve(
        &reg,
        "fig-disc:none_grid",
        SqrtSGeV::from_tev(13.6).unwrap(),
        &BTreeMap::new(),
        None,
        &opts,
    )
    .unwrap();
    let v: Value = serde_json::from_str(&json_disc).unwrap();
    assert!(
        v.get("curves").is_none(),
        "interp=none must omit curves: {v}"
    );
    assert!(v.get("bands").is_none(), "interp=none must omit bands: {v}");
    assert_eq!(v["points"][0]["x"].as_array().unwrap().len(), 3);
    assert_eq!(v["x_range"], serde_json::json!([50.0, 350.0]));
    assert_eq!(v["y_range"], serde_json::json!([0.1, 20.0]));
    assert_eq!(v["ratio_pad"], true);
    let foot = v["footnote"].as_str().unwrap();
    assert!(foot.contains(&disc_sha[..12]));
    assert!(!foot.contains(&disc_sha));

    // 2. Invalid axis range rejected cleanly!
    let bad_opts = FigOptions::new().with_x_range(300.0, 100.0);
    assert!(matches!(
        export_fig_process_curve(
            &reg,
            "fig-disc:none_grid",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &BTreeMap::new(),
            None,
            &bad_opts,
        ),
        Err(XsecError::InvalidValue {
            field: "x_range",
            ..
        })
    ));

    // 3. Log-y band floor when down >= 1.0 avoids wild 6-decade axis stretch!
    let u_big = TheoryUnc::new(
        TotalRule::Given,
        Some(AsymRel::new(1.5, 0.5).unwrap()),
        BTreeMap::new(),
    )
    .unwrap();
    let lock_floor = make_lock_from_samples(vec![
        make_synthetic_locked_sample(
            "P1",
            Some("test:floor@1.0"),
            13600,
            BTreeMap::from([("m".into(), 100.0)]),
            10.0,
            false,
            Some(u_big.clone()),
        ),
        make_synthetic_locked_sample(
            "P2",
            Some("test:floor@1.0"),
            13600,
            BTreeMap::from([("m".into(), 200.0)]),
            2.0,
            false,
            Some(u_big),
        ),
    ]);
    let vf: Value = serde_json::from_str(
        &export_fig_lock(&lock_floor, None, &FigOptions::new().with_log_y(true)).unwrap(),
    )
    .unwrap();
    let lo0 = vf["bands"][0]["y_lo"][0].as_f64().unwrap();
    let lo1 = vf["bands"][0]["y_lo"][1].as_f64().unwrap();
    // min_pos_y = 2.0 -> floor = 1.0 (NOT 1e-5)!
    assert!(
        (0.99..=10.0).contains(&lo0),
        "unexpected log floor lo0={lo0}"
    );
    assert!(
        (0.99..=2.0).contains(&lo1),
        "unexpected log floor lo1={lo1}"
    );
}

#[test]
fn gate6_ten_sample_four_era_end_to_end_correlation_combine_and_correctionlib() {
    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"

[[sample]]
name = "TT_22"
dataset = "/TTto2L2Nu/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
sqrt_s_tev = 13.6
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TT_22EE"
dataset = "/TTto2L2Nu/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
sqrt_s_tev = 13.6
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggF_22"
dataset = "/GluGluHto2B/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
sqrt_s_tev = 13.6
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.1, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggF_22EE"
dataset = "/GluGluHto2B/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
sqrt_s_tev = 13.6
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.1, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "VBF_22EE"
dataset = "/VBFHto2B/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
sqrt_s_tev = 13.6
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.09 }
generator = { xsec_pb = 4.07, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggHbb_16"
dataset = "/GluGluHToBB/RunIISummer20UL16/NANOAODSIM"
campaign = "UL16"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]
generator = { xsec_pb = 28.0, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggHbb_17"
dataset = "/GluGluHToBB/RunIISummer20UL17/NANOAODSIM"
campaign = "UL17"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]
generator = { xsec_pb = 28.0, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "bbH_16"
dataset = "/bbHToBB/RunIISummer20UL16/NANOAODSIM"
campaign = "UL16"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:bbh"
params = { m_h = 125.0 }
generator = { xsec_pb = 0.48, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "bbH_17"
dataset = "/bbHToBB/RunIISummer20UL17/NANOAODSIM"
campaign = "UL17"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:bbh"
params = { m_h = 125.0 }
generator = { xsec_pb = 0.48, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "GenOnly_22"
dataset = "/QCD_HT/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
sqrt_s_tev = 13.6
generator = { xsec_pb = 123.45, source = "GenXSecAnalyzer", matching = "mlm" }
"#,
    )
    .unwrap();

    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    assert_eq!(lock.payload.samples.len(), 10);

    // 1. Verify each same-process multi-era pair has 100% correlated combined uncertainty equal to per-sample total.
    for (pair_label, s1, s2, era1, era2) in [
        ("TT_2l", "TT_22", "TT_22EE", "Summer22", "Summer22EE"),
        ("ggF", "ggF_22", "ggF_22EE", "Summer22", "Summer22EE"),
        ("ggHbb", "ggHbb_16", "ggHbb_17", "UL16", "UL17"),
        ("bbH", "bbH_16", "bbH_17", "UL16", "UL17"),
    ] {
        let pair_toml = format!(
            r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.{era1}]
lumi = 20.0
unit = "inv_fb"
[eras.{era2}]
lumi = 30.0
unit = "inv_fb"
[[sample]]
name = "{s1}"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
f_neg = 0.0
[[sample]]
name = "{s2}"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
f_neg = 0.0
"#,
            lock.lock_sha256
        );
        let pm = LedgerManifest::from_toml_str(&pair_toml).unwrap();
        let pl = build_ledger(&pm, &lock, Some(&reg), LedgerOptions::new())
            .unwrap()
            .ledger;
        let single_tot = lock.payload.samples[s1]
            .unc
            .as_ref()
            .unwrap()
            .total()
            .unwrap();
        let shift = pl.payload.total_correlated_yield_shift.as_ref().unwrap();
        let y_tot = pl.payload.total_expected_yield;
        assert_rel_close(
            &format!("{pair_label} down"),
            shift.down_rel,
            single_tot.down,
            1e-12,
        );
        assert_rel_close(
            &format!("{pair_label} up"),
            shift.up_rel,
            single_tot.up,
            1e-12,
        );
        assert_rel_close(
            &format!("{pair_label} (y_tot - down_yield)/y_tot"),
            (y_tot - shift.down_yield) / y_tot,
            single_tot.down,
            1e-12,
        );
        assert_rel_close(
            &format!("{pair_label} (up_yield - y_tot)/y_tot"),
            (shift.up_yield - y_tot) / y_tot,
            single_tot.up,
            1e-12,
        );
    }

    // 2. Full 10-sample 4-era ledger.
    let full_ledger_toml = format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"

[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"
sqrt_s_tev = 13.6

[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
sqrt_s_tev = 13.6

[eras.UL16]
lumi = 36.31
unit = "inv_fb"
sqrt_s_tev = 13.0

[eras.UL17]
lumi = 41.48
unit = "inv_fb"
sqrt_s_tev = 13.0

[[sample]]
name = "TT_22"
sum_gen_weights = 24800000.0
n_events_raw = 35000000
f_neg = 0.145
[[sample]]
name = "TT_22EE"
sum_gen_weights = 81200000.0
n_events_raw = 115000000
f_neg = 0.147
[[sample]]
name = "ggF_22"
sum_gen_weights = 1250000.0
n_events_raw = 2000000
f_neg = 0.1875
[[sample]]
name = "ggF_22EE"
sum_gen_weights = 3100000.0
n_events_raw = 5000000
f_neg = 0.19
[[sample]]
name = "VBF_22EE"
sum_gen_weights = 980000.0
n_events_raw = 1000000
f_neg = 0.01
[[sample]]
name = "ggHbb_16"
sum_gen_weights = 2000000.0
n_events_raw = 2500000
f_neg = 0.10
[[sample]]
name = "ggHbb_17"
sum_gen_weights = 2200000.0
n_events_raw = 2750000
f_neg = 0.10
[[sample]]
name = "bbH_16"
sum_gen_weights = 500000.0
n_events_raw = 750000
f_neg = 0.16
[[sample]]
name = "bbH_17"
sum_gen_weights = 600000.0
n_events_raw = 900000
f_neg = 0.16
[[sample]]
name = "GenOnly_22"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
f_neg = 0.0
"#,
        lock.lock_sha256
    );
    let lm = LedgerManifest::from_toml_str(&full_ledger_toml).unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    assert_eq!(ledger.payload.samples.len(), 10);

    // 3. Combine export & datacard: exactly one nuisance per effective correlation key, zero per-era duplicates.
    let c_opts = CombineOptions::new()
        .with_bin_name("run2_run3_comb")
        .with_signal_processes(vec![
            "ggF_22".into(),
            "ggF_22EE".into(),
            "VBF_22EE".into(),
            "ggHbb_16".into(),
            "ggHbb_17".into(),
            "bbH_16".into(),
            "bbH_17".into(),
        ]);
    let combine = build_combine_from_ledger(&ledger, &c_opts).unwrap();
    let nuis_map: BTreeMap<String, &hep_xsec::export::CombineNuisance> = combine
        .nuisances
        .iter()
        .map(|n| (n.name.clone(), n))
        .collect();
    let nuis_names: BTreeSet<String> = nuis_map.keys().cloned().collect();
    assert_eq!(
        nuis_names.len(),
        combine.nuisances.len(),
        "duplicate nuisance names"
    );

    assert!(nuis_names.contains("xsec_lhc_higgs_wg_bbh_total"));
    assert!(nuis_names.contains("xsec_lhc_higgs_wg_br_h_to_bb"));
    assert!(nuis_names.contains("xsec_pdg_br_w_to_lnu"));
    assert!(nuis_names.contains("xsec_higgs_ggf_thu"));
    assert!(!nuis_names
        .iter()
        .any(|n| n.contains("bbH_16") || n.contains("bbH_17")));
    assert!(!nuis_names
        .iter()
        .any(|n| n.contains("TT_22") || n.contains("ggHbb_16")));

    // Check shared columns.
    assert_eq!(
        nuis_map["xsec_lhc_higgs_wg_bbh_total"]
            .effects
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["bbH_16", "bbH_17"]
    );
    assert_eq!(
        nuis_map["xsec_lhc_higgs_wg_br_h_to_bb"]
            .effects
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["ggHbb_16", "ggHbb_17"]
    );
    assert_eq!(
        nuis_map["xsec_pdg_br_w_to_lnu"]
            .effects
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["TT_22", "TT_22EE"]
    );
    assert!(nuis_map["xsec_higgs_ggf_thu"]
        .effects
        .contains_key("ggHbb_16"));
    assert!(nuis_map["xsec_higgs_ggf_thu"]
        .effects
        .contains_key("ggF_22"));

    let datacard = export_combine_datacard(&combine, &c_opts).unwrap();
    assert!(datacard.contains("Samples without theory uncertainties: GenOnly_22"));
    assert!(datacard.contains("pdf4lhc15"));

    // 4. correctionlib export on the 10-sample ledger: identical key sets on all 10 samples,
    //    and nuisance prefixes == Combine nuisance names 1-for-1!
    let cset_str = export_correctionlib_ledger(&ledger).unwrap();
    let cset: Value = serde_json::from_str(&cset_str).unwrap();
    let lw_corr = cset["corrections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "lumi_weight")
        .unwrap();
    let sample_entries = lw_corr["data"]["content"].as_array().unwrap();
    assert_eq!(sample_entries.len(), 10);

    let mut expected_keys: Option<BTreeSet<String>> = None;
    for item in sample_entries {
        let keys: BTreeSet<String> = item["value"]["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|kv| kv["key"].as_str().unwrap().to_string())
            .collect();
        match &expected_keys {
            None => expected_keys = Some(keys),
            Some(ref exp) => assert_eq!(
                &keys, exp,
                "sample '{}' has ragged variation keys",
                item["key"]
            ),
        }
    }
    let all_keys = expected_keys.unwrap();
    assert!(all_keys.contains("nominal"));
    assert!(all_keys.contains("total_up"));
    assert!(all_keys.contains("total_down"));

    let mut clib_prefixes = BTreeSet::new();
    for k in &all_keys {
        if let Some(p) = k.strip_suffix("_up") {
            if p != "total" {
                clib_prefixes.insert(p.to_string());
            }
        }
    }
    assert_eq!(clib_prefixes, nuis_names);
}

// ============================================================================
// v0.3.0 Wave 1: Multi-era Combine datacards, NuisancePreset, ledger mc_stat
// exports, and live sibling hep-combine / hep-fig consumer validation
// ============================================================================

#[test]
fn combine_v03_multi_era_process_map_presets_rename_and_nuisance_only() {
    let mut reg = bundled_registry().unwrap();
    // Mount an r5-style custom pack exercising every r5 THU/mb/split-PDF tag as well.
    let r5_style_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "r5-preset-test"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "R5Preset:2026"
arxiv = "2601.12345"

[[process]]
id = "bbh"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "R5Preset:2026"
unit = "pb"
value = 0.52
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
pdf = { down = 2.0, up = 2.0, correlation = "pdf_Higgs_gg" }
[process.unc.extra]
thu = { down = 15.0, up = 12.0, correlation = "higgs_bbh_thu" }
mb  = { down = 3.0, up = 3.0, correlation = "higgs_bbh_mb" }

[[process]]
id = "vbf_r5"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "R5Preset:2026"
unit = "pb"
value = 4.08
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
pdf = { down = 2.1, up = 2.1, correlation = "pdf_Higgs_qqbar" }
[process.unc.extra]
thu = { down = 0.4, up = 0.4, correlation = "higgs_vbf_thu" }

[[process]]
id = "tth_r5"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "R5Preset:2026"
unit = "pb"
value = 0.57
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
pdf = { down = 3.0, up = 3.0, correlation = "pdf_Higgs_ttH" }
[process.unc.extra]
thu = { down = 9.0, up = 6.0, correlation = "higgs_tth_thu" }
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(r5_style_pack).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggF_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]

[[sample]]
name = "ggF_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]

[[sample]]
name = "VBF_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_tautau"]

[[sample]]
name = "VBF_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_tautau"]

[[sample]]
name = "ttH_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:tth"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_gamgam"]

[[sample]]
name = "WH_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:wh"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_4l"]

[[sample]]
name = "ZH_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:zh"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_zz"]

[[sample]]
name = "ggZH_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:ggzh"
params = { m_h = 125.0 }

[[sample]]
name = "tHq_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:th_tchan"
params = { m_h = 125.0 }

[[sample]]
name = "tHs_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:th_schan"
params = { m_h = 125.0 }

[[sample]]
name = "tHW_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:twh"
params = { m_h = 125.0 }

[[sample]]
name = "bbH_22"
campaign = "Summer22"
process = "r5-preset-test:bbh"

[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "ST_tchan_22"
campaign = "Summer22"
process = "lhc-top:single_top_tchan"

[[sample]]
name = "ST_schan_22"
campaign = "Summer22"
process = "lhc-top:single_top_schan"

[[sample]]
name = "ST_tW_22"
campaign = "Summer22"
process = "lhc-top:single_top_tw"

[[sample]]
name = "ttZ_22"
campaign = "Summer22"
process = "lhc-top:ttz"

[[sample]]
name = "ttW_22"
campaign = "Summer22"
sqrt_s_tev = 13.0
process = "lhc-top-rare:ttw"

[[sample]]
name = "VBF_r5_22"
campaign = "Summer22"
process = "r5-preset-test:vbf_r5"

[[sample]]
name = "ttH_r5_22"
campaign = "Summer22"
process = "r5-preset-test:tth_r5"

[[sample]]
name = "tttt_22"
campaign = "Summer22"
process = "lhc-top-rare:tttt"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    // 1. Default single-bin keeps `columns` empty and emits `xsec_pdf4lhc15` warning.
    let default_opts = CombineOptions::new()
        .with_bin_name("sr")
        .with_signal_processes(vec!["ggF_22".into()]);
    let exp_def = build_combine_from_lock(&lock, Some(&reg), &default_opts).unwrap();
    assert!(exp_def.columns.is_empty());
    let card_def = export_combine_datacard(&exp_def, &default_opts).unwrap();
    assert!(card_def.contains("Note: xsec_pdf4lhc15"));

    // 2. Multi-era + process_map + CmsRun3 preset: check every single mapped tag & pdf4lhc15 split.
    let process_map = BTreeMap::from([
        ("ggF_22".into(), "ggF".into()),
        ("ggF_22EE".into(), "ggF".into()),
        ("VBF_22".into(), "VBF".into()),
        ("VBF_22EE".into(), "VBF".into()),
        ("ttH_22".into(), "ttH".into()),
        ("WH_22".into(), "WH".into()),
        ("ZH_22".into(), "ZH".into()),
        ("ggZH_22".into(), "ggZH".into()),
        ("tHq_22".into(), "tHq".into()),
        ("tHs_22".into(), "tHs".into()),
        ("tHW_22".into(), "tHW".into()),
        ("bbH_22".into(), "bbH".into()),
        ("TT_22".into(), "ttbar".into()),
        ("TT_22EE".into(), "ttbar".into()),
        ("ST_tchan_22".into(), "ST_tchan".into()),
        ("ST_schan_22".into(), "ST_schan".into()),
        ("ST_tW_22".into(), "ST_tW".into()),
        ("ttZ_22".into(), "ttZ".into()),
        ("ttW_22".into(), "ttW".into()),
        ("tttt_22".into(), "tttt".into()),
        ("VBF_r5_22".into(), "VBF_r5".into()),
        ("ttH_r5_22".into(), "ttH_r5".into()),
    ]);
    let cms_opts = CombineOptions::new()
        .with_bin_name("sr")
        .with_era_bins(true)
        .with_process_map(process_map.clone())
        .with_nuisance_preset(NuisancePreset::CmsRun3)
        .with_signal_processes(vec!["ggF".into(), "VBF".into(), "ttH_22".into()]);

    let exp_cms = build_combine_from_lock(&lock, Some(&reg), &cms_opts).unwrap();
    assert_eq!(exp_cms.columns.len(), 22);
    let nuis_cms: BTreeMap<&str, &hep_xsec::export::CombineNuisance> = exp_cms
        .nuisances
        .iter()
        .map(|n| (n.name.as_str(), n))
        .collect();

    for expected in [
        "QCDscale_ggH",
        "QCDscale_qqH",
        "QCDscale_VH",
        "QCDscale_ggZH",
        "QCDscale_ttH",
        "QCDscale_tHq",
        "QCDscale_tHq_schan",
        "QCDscale_tHW",
        "QCDscale_bbH",
        "mb_bbH",
        "QCDscale_ttbar",
        "QCDscale_singletop_tchan",
        "QCDscale_singletop_schan",
        "QCDscale_singletop_tW",
        "QCDscale_ttZ",
        "QCDscale_ttW",
        "QCDscale_tttt",
        "pdf_Higgs_gg",
        "pdf_Higgs_qqbar",
        "pdf_Higgs_ttH",
        "pdf_gg",
        "pdf_qqbar",
        "alpha_s",
        "mtop",
        "BR_hbb",
        "BR_htt",
        "BR_hgg",
        "BR_hzz",
    ] {
        assert!(
            nuis_cms.contains_key(expected),
            "CmsRun3 preset missing expected nuisance '{expected}'; got keys: {:?}",
            nuis_cms.keys().collect::<Vec<_>>()
        );
    }
    // No accidental `_2` disambiguation on unified preset names!
    assert!(!nuis_cms.contains_key("QCDscale_VH_2"));
    assert!(!nuis_cms.contains_key("BR_hzz_2"));
    assert!(!nuis_cms.contains_key("pdf_Higgs_gg_2"));
    assert!(!nuis_cms.contains_key("xsec_pdf4lhc15"));

    // Verify WH + ZH unified onto QCDscale_VH, and br_h_to_4l + br_h_to_zz unified onto BR_hzz!
    assert!(nuis_cms["QCDscale_VH"].effects.contains_key("WH_22"));
    assert!(nuis_cms["QCDscale_VH"].effects.contains_key("ZH_22"));
    assert!(nuis_cms["BR_hzz"].effects.contains_key("WH_22"));
    assert!(nuis_cms["BR_hzz"].effects.contains_key("ZH_22"));

    // Verify pdf4lhc15 split across ggF/ggZH/bbH -> pdf_Higgs_gg, VBF/WH/ZH -> pdf_Higgs_qqbar, ttH/tHq/tHs/tHW -> pdf_Higgs_ttH!
    assert!(nuis_cms["pdf_Higgs_gg"].effects.contains_key("ggF_22"));
    assert!(nuis_cms["pdf_Higgs_gg"].effects.contains_key("ggF_22EE"));
    assert!(nuis_cms["pdf_Higgs_gg"].effects.contains_key("ggZH_22"));
    assert!(nuis_cms["pdf_Higgs_gg"].effects.contains_key("bbH_22"));
    assert!(!nuis_cms["pdf_Higgs_gg"].effects.contains_key("VBF_22"));
    assert!(nuis_cms["pdf_Higgs_qqbar"].effects.contains_key("VBF_22"));
    assert!(nuis_cms["pdf_Higgs_qqbar"].effects.contains_key("VBF_22EE"));
    assert!(nuis_cms["pdf_Higgs_qqbar"].effects.contains_key("WH_22"));
    assert!(nuis_cms["pdf_Higgs_qqbar"].effects.contains_key("ZH_22"));
    assert!(nuis_cms["pdf_Higgs_qqbar"]
        .effects
        .contains_key("VBF_r5_22"));
    assert!(nuis_cms["pdf_Higgs_ttH"].effects.contains_key("ttH_22"));
    assert!(nuis_cms["pdf_Higgs_ttH"].effects.contains_key("ttH_r5_22"));
    assert!(nuis_cms["pdf_Higgs_ttH"].effects.contains_key("tHq_22"));
    assert!(nuis_cms["pdf_Higgs_ttH"].effects.contains_key("tHs_22"));
    assert!(nuis_cms["pdf_Higgs_ttH"].effects.contains_key("tHW_22"));
    assert!(nuis_cms["QCDscale_qqH"].effects.contains_key("VBF_22"));
    assert!(nuis_cms["QCDscale_qqH"].effects.contains_key("VBF_r5_22"));
    assert!(nuis_cms["QCDscale_ttH"].effects.contains_key("ttH_22"));
    assert!(nuis_cms["QCDscale_ttH"].effects.contains_key("ttH_r5_22"));

    let card_cms = export_combine_datacard(&exp_cms, &cms_opts).unwrap();
    assert!(card_cms.contains("imax 2 number of channels"));
    assert!(card_cms.contains("jmax 18 number of backgrounds")); // 19 distinct processes - 1
    assert!(!card_cms.contains("Note: xsec_pdf4lhc15"));

    // 3. Lhchwg preset + post-preset nuisance_rename matching preset name, default xsec_* name, and raw tag!
    let lhchwg_opts = CombineOptions::new()
        .with_bin_name("ch")
        .with_era_bins(true)
        .with_process_map(process_map.clone())
        .with_nuisance_preset(NuisancePreset::Lhchwg)
        .with_nuisance_rename(BTreeMap::from([
            ("QCDscale_ttbar".into(), "theory_ttbar_scale".into()), // preset name
            ("xsec_higgs_ggf_thu".into(), "theory_ggH_thu".into()), // default xsec_* name
            ("m_top".into(), "CMS_mtop_172p5".into()),              // raw correlation tag
        ]))
        .with_nuisance_only(true);
    let exp_lhc = build_combine_from_lock(&lock, Some(&reg), &lhchwg_opts).unwrap();
    let lhc_names: BTreeSet<&str> = exp_lhc.nuisances.iter().map(|n| n.name.as_str()).collect();
    assert!(lhc_names.contains("theory_ttbar_scale"));
    assert!(lhc_names.contains("theory_ggH_thu"));
    assert!(lhc_names.contains("CMS_mtop_172p5"));
    assert!(lhc_names.contains("BR_hbb"));

    // nuisance_only succeeds with empty signal_processes!
    let card_nuis_only = export_combine_datacard(&exp_lhc, &lhchwg_opts).unwrap();
    assert!(card_nuis_only.contains("# columns: "));
    assert!(card_nuis_only.contains("(ch_Summer22,ggF)"));
    assert!(card_nuis_only.contains("(ch_Summer22EE,ggF)"));
    assert!(!card_nuis_only.contains("imax "));
    assert!(!card_nuis_only.contains("observation"));
    assert!(card_nuis_only.contains("theory_ttbar_scale"));
    assert!(card_nuis_only.contains("theory_xsec group = "));

    // 4. Ledger `era` takes precedence over `campaign` for `--era-bins`!
    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Run3_2022preEE]
lumi = 7.9804
unit = "inv_fb"
[eras.Run3_2022postEE]
lumi = 26.6717
unit = "inv_fb"

[[sample]]
name = "ggF_22"
era = "Run3_2022preEE"
sum_gen_weights = 5000000.0
n_events_raw = 5000000

[[sample]]
name = "ggF_22EE"
era = "Run3_2022postEE"
sum_gen_weights = 5000000.0
n_events_raw = 5000000

[[sample]]
name = "TT_22"
era = "Run3_2022preEE"
sum_gen_weights = 10000000.0
n_events_raw = 10000000

[[sample]]
name = "TT_22EE"
era = "Run3_2022postEE"
sum_gen_weights = 10000000.0
n_events_raw = 10000000
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let led_opts = CombineOptions::new()
        .with_bin_name("sr")
        .with_era_bins(true)
        .with_process_map(BTreeMap::from([
            ("ggF_22".into(), "ggF".into()),
            ("ggF_22EE".into(), "ggF".into()),
            ("TT_22".into(), "ttbar".into()),
            ("TT_22EE".into(), "ttbar".into()),
        ]))
        .with_nuisance_preset(NuisancePreset::CmsRun3)
        .with_signal_processes(vec!["ggF".into()]);
    let exp_led = build_combine_from_ledger(&ledger, &led_opts).unwrap();
    let bins: BTreeSet<&str> = exp_led.columns.iter().map(|c| c.bin.as_str()).collect();
    assert_eq!(
        bins,
        BTreeSet::from(["sr_Run3_2022preEE", "sr_Run3_2022postEE"])
    );

    // 5. Error guards: collision, missing era, unknown signal, invalid process_map target.
    assert!(matches!(
        build_combine_from_lock(
            &lock,
            Some(&reg),
            &CombineOptions::new().with_process_map(process_map)
        ),
        Err(XsecError::ExportError(_))
    ));
    let m_no_era = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_noera"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let lock_no_era = build_lock(&m_no_era, &reg, LockOptions::new())
        .unwrap()
        .lock;
    assert!(matches!(
        build_combine_from_lock(
            &lock_no_era,
            Some(&reg),
            &CombineOptions::new().with_era_bins(true)
        ),
        Err(XsecError::ExportError(_))
    ));
    assert!(matches!(
        build_combine_from_lock(
            &lock_no_era,
            Some(&reg),
            &CombineOptions::new()
                .with_process_map(BTreeMap::from([("TT_noera".into(), "123".into())]))
        ),
        Err(XsecError::ExportError(_))
    ));
}

#[test]
fn ledger_v03_mc_stat_and_input_digest_exports_csv_json_correctionlib() {
    use hep_xsec::ledger::{compute_input_digest, NormLedger};

    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "ggF_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"

[[sample]]
name = "TT_22"
sum_gen_weights = 2000000.0
n_events_raw = 2500000

[[sample]]
name = "ggF_22"
sum_gen_weights = 1000000.0
n_events_raw = 1200000
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let base_ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // 1. All samples carry sum_gen_weights_sq, mc_stat_yield, mc_stat_rel, input_digest.
    let mut full_payload = base_ledger.payload.clone();
    let mut tot_var = 0.0;
    let tt_digest = compute_input_digest(&["sim://run3/tt_1.root", "sim://run3/tt_2.root"]);
    let ggf_digest = compute_input_digest(&["sim://run3/ggf_1.root"]);
    for (name, s) in &mut full_payload.samples {
        let sum_w2: f64 = if name == "TT_22" { 5.0e6 } else { 2.5e6 };
        let mc_rel = sum_w2.sqrt() / s.sum_gen_weights.abs();
        let mc_y = s.lumi_weight.weight().abs() * sum_w2.sqrt();
        s.n_eff = Some((s.sum_gen_weights * s.sum_gen_weights) / sum_w2);
        s.sum_gen_weights_sq = Some(sum_w2);
        s.mc_stat_yield = Some(mc_y);
        s.mc_stat_rel = Some(mc_rel);
        s.input_digest = Some(if name == "TT_22" {
            tt_digest.clone()
        } else {
            ggf_digest.clone()
        });
        tot_var += mc_y * mc_y;
    }
    full_payload.total_mc_stat_yield = Some(tot_var.sqrt());
    let full_ledger = NormLedger::from_payload(full_payload.clone()).unwrap();

    // CSV: uniform 11 columns with populated MC stat floats.
    let csv_full = export_ledger_csv(&full_ledger).unwrap();
    let lines: Vec<&str> = csv_full.lines().collect();
    assert_eq!(
        lines[0],
        "sample,era,xsec_pb,lumi_inv_pb,sum_gen_weights,n_events_raw,lumi_weight,expected_yield,sum_gen_weights_sq,mc_stat_yield,mc_stat_rel"
    );
    assert_eq!(lines.len(), 3);
    for row in &lines[1..] {
        let cols: Vec<&str> = row.split(',').collect();
        assert_eq!(cols.len(), 11);
        assert!(!cols[8].is_empty() && !cols[9].is_empty() && !cols[10].is_empty());
        assert!(cols[8].contains('.') || cols[8].contains('e'));
    }

    // JSON: includes sum_gen_weights_sq, mc_stat_yield, mc_stat_rel, input_digest, total_mc_stat_yield.
    let json_full = export_ledger_json(&full_ledger).unwrap();
    let jval: Value = serde_json::from_str(&json_full).unwrap();
    assert_rel_close(
        "total_mc_stat_yield",
        jval["payload"]["total_mc_stat_yield"].as_f64().unwrap(),
        tot_var.sqrt(),
        1e-12,
    );
    assert_eq!(
        jval["payload"]["samples"]["TT_22"]["input_digest"].as_str(),
        Some(tt_digest.as_str())
    );
    assert_eq!(
        jval["payload"]["samples"]["ggF_22"]["input_digest"].as_str(),
        Some(ggf_digest.as_str())
    );
    let reparsed = NormLedger::from_json_str(&json_full).unwrap();
    assert_eq!(reparsed, full_ledger);

    // correctionlib: emits 5th correction `mc_stat_rel` when ALL samples have it.
    let cset_full_str = export_correctionlib_ledger(&full_ledger).unwrap();
    let cset_full: Value = serde_json::from_str(&cset_full_str).unwrap();
    assert_eq!(cset_full["corrections"].as_array().unwrap().len(), 5);
    validate_correction_set_v2(&cset_full, "lumi_weight", &["sample", "variation"]);
    validate_correction_set_v2(&cset_full, "lumi_weight_ratio", &["sample", "variation"]);
    validate_correction_set_v2(&cset_full, "sum_gen_weights", &["sample"]);
    validate_correction_set_v2(&cset_full, "n_events_raw", &["sample"]);
    validate_correction_set_v2(&cset_full, "mc_stat_rel", &["sample"]);
    for corr in cset_full["corrections"].as_array().unwrap() {
        let d = corr["description"].as_str().unwrap();
        assert!(!d.contains('[') && !d.contains(']'));
    }
    for sname in ["TT_22", "ggF_22"] {
        assert_rel_close(
            &format!("mc_stat_rel {sname}"),
            eval_correction_v2(&cset_full, "mc_stat_rel", &[sname]).unwrap(),
            full_ledger.payload.samples[sname].mc_stat_rel.unwrap(),
            1e-12,
        );
    }

    // 2. Partial mc_stat_rel (only TT_22 has it): CSV keeps 11 columns with empty cells for ggF_22;
    //    correctionlib omits `mc_stat_rel` and keeps exact 4 corrections!
    let mut partial_payload = full_payload;
    let ggf_s = partial_payload.samples.get_mut("ggF_22").unwrap();
    ggf_s.sum_gen_weights_sq = None;
    ggf_s.mc_stat_yield = None;
    ggf_s.mc_stat_rel = None;
    partial_payload.total_mc_stat_yield = None;
    let partial_ledger = NormLedger::from_payload(partial_payload).unwrap();

    let csv_partial = export_ledger_csv(&partial_ledger).unwrap();
    let p_lines: Vec<&str> = csv_partial.lines().collect();
    assert_eq!(p_lines.len(), 3);
    let ggf_row = p_lines.iter().find(|l| l.starts_with("ggF_22,")).unwrap();
    assert!(ggf_row.ends_with(",,,"));

    let cset_partial_str = export_correctionlib_ledger(&partial_ledger).unwrap();
    let cset_partial: Value = serde_json::from_str(&cset_partial_str).unwrap();
    let p_corrs = cset_partial["corrections"].as_array().unwrap();
    assert_eq!(p_corrs.len(), 4);
    assert!(!p_corrs.iter().any(|c| c["name"] == "mc_stat_rel"));
}

fn resolve_sibling_binary(
    env_var: &str,
    sibling_dir: &str,
    bin_name: &str,
) -> Option<std::path::PathBuf> {
    if let Some(val) = std::env::var_os(env_var) {
        if !val.is_empty() {
            let p = std::path::PathBuf::from(val);
            assert!(
                p.is_file(),
                "{env_var} was set to '{}', which does not exist as a file",
                p.display()
            );
            return Some(p);
        }
    }
    let candidate = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(sibling_dir)
        .join("target/release")
        .join(bin_name);
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn live_sibling_hep_combine_and_hep_fig_consumer_validation() {
    use std::process::Command;

    let combine_bin = resolve_sibling_binary("HEP_COMBINE_BIN", "hep-combine", "hep-combine");
    let fig_bin = resolve_sibling_binary("HEP_FIG_BIN", "hep-fig", "hep-fig");
    if combine_bin.is_none() && fig_bin.is_none() {
        return;
    }

    let tmp_dir =
        std::env::temp_dir().join(format!("hep-xsec-live-sibling-v03-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let _guard = TempDirGuard(tmp_dir.clone());

    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggF_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]

[[sample]]
name = "ggF_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]

[[sample]]
name = "VBF_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]

[[sample]]
name = "WH_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:wh"
params = { m_h = 125.0 }

[[sample]]
name = "ZH_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:zh"
params = { m_h = 125.0 }

[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    if let Some(combine_path) = combine_bin {
        let proc_map = BTreeMap::from([
            ("ggF_22".into(), "ggF".into()),
            ("ggF_22EE".into(), "ggF".into()),
            ("VBF_22EE".into(), "VBF".into()),
            ("WH_22".into(), "WH".into()),
            ("ZH_22".into(), "ZH".into()),
            ("TT_22".into(), "ttbar".into()),
            ("TT_22EE".into(), "ttbar".into()),
        ]);

        let cases: Vec<(&str, CombineOptions, &str)> = vec![
            (
                "single_bin_default.txt",
                CombineOptions::new()
                    .with_bin_name("sr_hbb")
                    .with_signal_processes(vec![
                        "ggF_22".into(),
                        "ggF_22EE".into(),
                        "VBF_22EE".into(),
                    ]),
                "1 bins, 7 processes (3 signal)",
            ),
            (
                "multi_era_default.txt",
                CombineOptions::new()
                    .with_bin_name("sr")
                    .with_era_bins(true)
                    .with_process_map(proc_map.clone())
                    .with_signal_processes(vec!["ggF".into(), "VBF".into()]),
                "2 bins, 5 processes (2 signal)",
            ),
            (
                "multi_era_cms_run3.txt",
                CombineOptions::new()
                    .with_bin_name("sr")
                    .with_era_bins(true)
                    .with_process_map(proc_map.clone())
                    .with_nuisance_preset(NuisancePreset::CmsRun3)
                    .with_signal_processes(vec!["ggF".into(), "VBF".into()]),
                "2 bins, 5 processes (2 signal)",
            ),
            (
                "multi_era_lhchwg_renamed.txt",
                CombineOptions::new()
                    .with_bin_name("sr")
                    .with_era_bins(true)
                    .with_process_map(proc_map)
                    .with_nuisance_preset(NuisancePreset::Lhchwg)
                    .with_nuisance_rename(BTreeMap::from([(
                        "QCDscale_ttbar".into(),
                        "CMS_ttbar_scale".into(),
                    )]))
                    .with_signal_processes(vec!["ggF".into(), "VBF".into()]),
                "2 bins, 5 processes (2 signal)",
            ),
        ];

        for (filename, opts, expected_summary_frag) in cases {
            let exp = build_combine_from_lock(&lock, Some(&reg), &opts).unwrap();
            let card = export_combine_datacard(&exp, &opts).unwrap();
            let card_path = tmp_dir.join(filename);
            std::fs::write(&card_path, &card).unwrap();

            let sum_out = Command::new(&combine_path)
                .arg("summary")
                .arg(&card_path)
                .output()
                .expect("failed to execute hep-combine summary");
            let sum_stdout = String::from_utf8_lossy(&sum_out.stdout);
            let sum_stderr = String::from_utf8_lossy(&sum_out.stderr);
            assert!(
                sum_out.status.success(),
                "hep-combine summary failed on {filename}:\nstdout:\n{sum_stdout}\nstderr:\n{sum_stderr}\ncard:\n{card}"
            );
            assert!(
                sum_stdout.contains(expected_summary_frag),
                "hep-combine summary on {filename} expected '{expected_summary_frag}', got:\n{sum_stdout}"
            );

            let lint_out = Command::new(&combine_path)
                .arg("lint")
                .arg(&card_path)
                .output()
                .expect("failed to execute hep-combine lint");
            let lint_stdout = String::from_utf8_lossy(&lint_out.stdout);
            let lint_stderr = String::from_utf8_lossy(&lint_out.stderr);
            assert!(
                lint_out.status.success(),
                "hep-combine lint failed on {filename}:\nstdout:\n{lint_stdout}\nstderr:\n{lint_stderr}\ncard:\n{card}"
            );
            assert!(
                lint_stdout.contains("no findings"),
                "hep-combine lint reported findings on {filename}:\n{lint_stdout}\ncard:\n{card}"
            );

            let val_out = Command::new(&combine_path)
                .arg("validate")
                .arg(&card_path)
                .output()
                .expect("failed to execute hep-combine validate");
            let val_stdout = String::from_utf8_lossy(&val_out.stdout);
            let val_stderr = String::from_utf8_lossy(&val_out.stderr);
            assert!(
                val_out.status.success(),
                "hep-combine validate failed on {filename}:\nstdout:\n{val_stdout}\nstderr:\n{val_stderr}\ncard:\n{card}"
            );
            assert!(
                val_stdout.contains("0 errors, 0 warnings"),
                "hep-combine validate reported errors/warnings on {filename}:\n{val_stdout}\ncard:\n{card}"
            );
        }
    }

    if let Some(fig_path) = fig_bin {
        let proc_spec = export_fig_process_curve(
            &reg,
            "lhc-higgs-wg@interim-2024:ggf",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &BTreeMap::new(),
            Some("m_h"),
            &FigOptions::new().with_title("ggF 13.6 TeV"),
        )
        .unwrap();
        let lock_spec = export_fig_lock(
            &lock,
            Some(&reg),
            &FigOptions::new().with_title("Multi-era Lock Summary"),
        )
        .unwrap();

        for (stem, spec_json) in [("proc_curve", proc_spec), ("lock_summary", lock_spec)] {
            let spec_path = tmp_dir.join(format!("{stem}.json"));
            let svg_path = tmp_dir.join(format!("{stem}.svg"));
            std::fs::write(&spec_path, &spec_json).unwrap();

            let fig_out = Command::new(&fig_path)
                .arg("curve1d")
                .arg(&spec_path)
                .arg("--out")
                .arg(&svg_path)
                .output()
                .expect("failed to execute hep-fig curve1d");
            let fig_stdout = String::from_utf8_lossy(&fig_out.stdout);
            let fig_stderr = String::from_utf8_lossy(&fig_out.stderr);
            assert!(
                fig_out.status.success(),
                "hep-fig curve1d failed on {stem}:\nstdout:\n{fig_stdout}\nstderr:\n{fig_stderr}"
            );
            let svg = std::fs::read_to_string(&svg_path).expect("hep-fig did not write SVG output");
            assert!(
                svg.contains("<svg"),
                "hep-fig SVG output for {stem} missing '<svg' tag (len={})",
                svg.len()
            );
        }
    }
}

#[test]
fn v03_r5_ggf_times_br_preserves_decomposed_nuisances_and_theory_thu_group() {
    // Regression test for Wave 2 Physics Audit P-BLOCKER 1 & P-MAJOR 1:
    // `lhc-higgs-wg@r5-2026:ggf` multiplied by `lhc-higgs-wg@yr4:br_h_to_4l` (the exact README
    // Quickstart pattern) MUST preserve decomposed nuisances (`QCDscale_ggH`, `pdf_Higgs_gg`,
    // `alpha_s`, `BR_hzz`) across LockFile, NormLedger, Combine (`CmsRun3`/`Default`), and
    // `correctionlib`, NEVER collapsing into an opaque `anchor` blob and ALWAYS classifying
    // `QCDscale_ggH` / `xsec_higgs_ggf_thu` in `theory_thu` (NOT `theory_pdf_th`).
    let reg = hep_xsec::bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_H4l_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@r5-2026:ggf"
params = { m_h = 125.09 }
br = ["lhc-higgs-wg@yr4:br_h_to_4l"]
[[sample]]
name = "VBF_H4l_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@r5-2026:vbf"
params = { m_h = 125.09 }
br = ["lhc-higgs-wg@yr4:br_h_to_4l"]
[[sample]]
name = "TTto2L2Nu_22EE"
campaign = "Summer22EE"
process = "lhc-top@2026.12:ttbar"
br = ["pdg-br@2026:w_to_lnu", "pdg-br@2026:w_to_lnu"]
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::default())
        .unwrap()
        .lock;

    // 1. LockFile sample unc keeps `thu`, `pdf_th`, `pdf`, `alphas`, `br_h_to_4l` (NO `anchor`).
    let ggf_s = &lock.payload.samples["ggF_H4l_22EE"];
    let ggf_u = ggf_s.unc.as_ref().unwrap();
    assert!(!ggf_u.components.contains_key("anchor"));
    for k in ["thu", "pdf_th", "pdf", "alphas", "br_h_to_4l"] {
        assert!(
            ggf_u.components.contains_key(k),
            "missing '{k}' on lock unc"
        );
    }

    // 2. NormLedger correlates `alpha_s` across ggF + VBF and `lhc-higgs-wg:br_h_to_4l` across ggF + VBF.
    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
[[sample]]
name = "ggF_H4l_22EE"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
[[sample]]
name = "VBF_H4l_22EE"
sum_gen_weights = 500000.0
n_events_raw = 500000
[[sample]]
name = "TTto2L2Nu_22EE"
sum_gen_weights = 50000000.0
n_events_raw = 50000000
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    assert!(!ledger
        .payload
        .correlated_yield_shifts
        .contains_key("lhc-higgs-wg:ggf/anchor"));
    assert!(ledger
        .payload
        .correlated_yield_shifts
        .contains_key("higgs_ggf_thu"));
    assert!(ledger
        .payload
        .correlated_yield_shifts
        .contains_key("pdf_Higgs_gg"));
    assert_eq!(
        ledger.payload.correlated_yield_shifts["alphas"].samples,
        vec!["VBF_H4l_22EE", "ggF_H4l_22EE"]
    );
    assert_eq!(
        ledger.payload.correlated_yield_shifts["lhc-higgs-wg:br_h_to_4l"].samples,
        vec!["VBF_H4l_22EE", "ggF_H4l_22EE"]
    );

    // 3. Combine (`CmsRun3`) emits `QCDscale_ggH`, `pdf_Higgs_gg`, `alpha_s`, `BR_hzz`,
    //    zero `xsec_lhc_higgs_wg_ggf_anchor`, and places `QCDscale_ggH` in `theory_thu` (NOT `theory_pdf_th`).
    let opts = CombineOptions::new()
        .with_bin_name("sr")
        .with_era_bins(true)
        .with_signal_processes(vec!["ggH".to_string(), "qqH".to_string()])
        .with_process_map(BTreeMap::from([
            ("ggF_H4l_22EE".to_string(), "ggH".to_string()),
            ("VBF_H4l_22EE".to_string(), "qqH".to_string()),
            ("TTto2L2Nu_22EE".to_string(), "ttbar".to_string()),
        ]))
        .with_nuisance_preset(NuisancePreset::CmsRun3);
    let comb = build_combine_from_ledger(&ledger, &opts).unwrap();
    let nuis_names: BTreeSet<&str> = comb.nuisances.iter().map(|n| n.name.as_str()).collect();
    for expected in [
        "QCDscale_ggH",
        "QCDscale_qqH",
        "QCDscale_ttbar",
        "pdf_Higgs_gg",
        "pdf_Higgs_qqbar",
        "alpha_s",
        "BR_hzz",
    ] {
        assert!(
            nuis_names.contains(expected),
            "missing '{expected}' in Combine CmsRun3 export: {nuis_names:?}"
        );
    }
    assert!(
        !nuis_names.iter().any(|n| n.contains("anchor")),
        "unexpected opaque anchor nuisance in Combine export: {nuis_names:?}"
    );
    assert!(
        comb.groups
            .get("theory_thu")
            .is_some_and(|g| g.contains(&"QCDscale_ggH".to_string())),
        "QCDscale_ggH must be in theory_thu group, got groups: {:?}",
        comb.groups
    );
    assert!(
        !comb.groups.contains_key("theory_pdf_th"),
        "theory_pdf_th group must not hijack QCDscale_ggH: {:?}",
        comb.groups
    );
    // `QCDscale_ggH` combines `thu` (-4.65%/+1.65%) + `pdf_th` (-2.36%/+2.36%) linearly = -7.01%/+4.01% -> (0.9299, 1.0401).
    let qcd_ggh = comb
        .nuisances
        .iter()
        .find(|n| n.name == "QCDscale_ggH")
        .unwrap();
    let (k_dn, k_up) = qcd_ggh.effects["ggF_H4l_22EE"];
    assert!((k_dn - (1.0 - 0.0701)).abs() < 1e-12, "got k_dn={k_dn}");
    assert!((k_up - (1.0 + 0.0401)).abs() < 1e-12, "got k_up={k_up}");

    // Also verify Default preset classifies `xsec_higgs_ggf_thu` into `theory_thu` (NOT `theory_pdf_th`).
    let comb_default = build_combine_from_lock(&lock, Some(&reg), &CombineOptions::new()).unwrap();
    assert!(
        comb_default
            .groups
            .get("theory_thu")
            .is_some_and(|g| g.contains(&"xsec_higgs_ggf_thu".to_string())),
        "xsec_higgs_ggf_thu must be in theory_thu group under Default preset: {:?}",
        comb_default.groups
    );
    assert!(!comb_default.groups.contains_key("theory_pdf_th"));

    // 4. `correctionlib` v2 export exposes `xsec_higgs_ggf_thu`, `xsec_pdf_Higgs_gg`, `xsec_alphas`,
    //    `xsec_lhc_higgs_wg_br_h_to_4l` and zero `anchor` variation keys.
    let clib_json = export_correctionlib_ledger(&ledger).unwrap();
    assert!(clib_json.contains("xsec_higgs_ggf_thu_down"));
    assert!(clib_json.contains("xsec_pdf_Higgs_gg_up"));
    assert!(clib_json.contains("xsec_alphas_up"));
    assert!(clib_json.contains("xsec_lhc_higgs_wg_br_h_to_4l_up"));
    assert!(!clib_json.contains("ggf_anchor"));
}

#[test]
fn v03_combine_presets_process_conditional_pdf4lhc21_mtop_and_v01_residual_warning() {
    use hep_xsec::export::{escape_latex, LatexGroupBy};
    use hep_xsec::uses_legacy_residual_decomposition;
    use std::process::Command;

    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top@2026.12:ttbar"
[[sample]]
name = "ST_tchan_22"
campaign = "Summer22"
process = "lhc-top@2026.12:single_top_tchan"
[[sample]]
name = "ST_tW_22"
campaign = "Summer22"
process = "lhc-top@2026.12:single_top_tw"
[[sample]]
name = "ST_schan_22"
campaign = "Summer22"
process = "lhc-top@2026.12:single_top_schan"
[[sample]]
name = "TTZ_13"
campaign = "UL18"
sqrt_s_tev = 13.0
process = "lhc-top@2026.12:ttz"
[[sample]]
name = "TT_13"
campaign = "UL18"
sqrt_s_tev = 13.0
process = "lhc-top@2026.12:ttbar"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    for preset in [NuisancePreset::CmsRun3, NuisancePreset::Lhchwg] {
        let opts = CombineOptions::new()
            .with_bin_name("sr_top")
            .with_era_bins(true)
            .with_nuisance_preset(preset)
            .with_signal_processes(vec!["TT_22".to_string(), "TTZ_13".to_string()]);
        let comb = build_combine_from_lock(&lock, Some(&reg), &opts).unwrap();
        let by_name: BTreeMap<&str, &hep_xsec::export::CombineNuisance> = comb
            .nuisances
            .iter()
            .map(|n| (n.name.as_str(), n))
            .collect();

        // pdf4lhc21 MUST split process-conditionally:
        // ttbar & ttz -> pdf_gg; single_top_tchan & single_top_tw -> pdf_qg; single_top_schan -> pdf_qqbar.
        let pdf_gg = by_name.get("pdf_gg").expect("missing pdf_gg");
        assert!(pdf_gg.effects.contains_key("TT_22"));
        assert!(pdf_gg.effects.contains_key("TTZ_13"));
        assert!(!pdf_gg.effects.contains_key("ST_tchan_22"));
        assert!(!pdf_gg.effects.contains_key("ST_tW_22"));
        assert!(!pdf_gg.effects.contains_key("ST_schan_22"));

        let pdf_qg = by_name.get("pdf_qg").expect("missing pdf_qg");
        assert!(pdf_qg.effects.contains_key("ST_tchan_22"));
        assert!(pdf_qg.effects.contains_key("ST_tW_22"));
        assert!(!pdf_qg.effects.contains_key("TT_22"));
        assert!(!pdf_qg.effects.contains_key("ST_schan_22"));

        let pdf_qqbar = by_name.get("pdf_qqbar").expect("missing pdf_qqbar");
        assert!(pdf_qqbar.effects.contains_key("ST_schan_22"));
        assert!(!pdf_qqbar.effects.contains_key("TT_22"));
        assert!(!pdf_qqbar.effects.contains_key("ST_tchan_22"));

        // m_top MUST map to `mtop` (NOT `mtop_ttbar`).
        assert!(
            by_name.contains_key("mtop") && !by_name.contains_key("mtop_ttbar"),
            "expected mtop instead of mtop_ttbar under {preset:?}: {:?}",
            by_name.keys().collect::<Vec<_>>()
        );
        let mtop = by_name["mtop"];
        assert!(mtop.effects.contains_key("TT_22"));
        assert!(mtop.effects.contains_key("ST_tchan_22"));
        assert!(mtop.effects.contains_key("ST_tW_22"));

        // Live hep-combine validation if available.
        let card = export_combine_datacard(&comb, &opts).unwrap();
        if let Some(combine_bin) =
            resolve_sibling_binary("HEP_COMBINE_BIN", "hep-combine", "hep-combine")
        {
            let tmp = std::env::temp_dir().join(format!(
                "hep_xsec_top_preset_{}_{:?}.txt",
                std::process::id(),
                preset
            ));
            std::fs::write(&tmp, &card).unwrap();
            let val = Command::new(&combine_bin)
                .arg("validate")
                .arg(&tmp)
                .output()
                .unwrap();
            assert!(
                val.status.success(),
                "hep-combine validate failed for {preset:?}:\nstdout:\n{}\nstderr:\n{}\ncard:\n{card}",
                String::from_utf8_lossy(&val.stdout),
                String::from_utf8_lossy(&val.stderr)
            );
            let lint = Command::new(&combine_bin)
                .arg("lint")
                .arg(&tmp)
                .output()
                .unwrap();
            assert!(
                lint.status.success(),
                "hep-combine lint failed for {preset:?}: {}",
                String::from_utf8_lossy(&lint.stderr)
            );
            let lint_out = String::from_utf8_lossy(&lint.stdout);
            assert!(
                lint_out.contains("no findings"),
                "expected 'no findings' from hep-combine lint for {preset:?}, got:\n{lint_out}"
            );
            let _ = std::fs::remove_file(&tmp);
        }
    }

    // Legacy v0.1.0 residual decomposition warning in Combine datacard!
    let mut legacy_payload = lock.payload.clone();
    let tt_s = legacy_payload.samples.get_mut("TT_22").unwrap();
    // Simulate a v0.1.0 lock where `Given` total is larger than its recorded components (e.g. BR folded into total).
    let legacy_unc = hep_xsec::TheoryUnc::new(
        hep_xsec::TotalRule::Given,
        Some(hep_xsec::AsymRel::new(0.10, 0.10).unwrap()),
        BTreeMap::from([(
            "scale".to_string(),
            hep_xsec::UncComponent::new(0.03, 0.03, Some("top_ttbar_scale".to_string())).unwrap(),
        )]),
    )
    .unwrap();
    assert!(uses_legacy_residual_decomposition(
        tt_s.process.as_deref(),
        &legacy_unc
    ));
    tt_s.unc = Some(legacy_unc);
    let legacy_lock = hep_xsec::LockFile::from_payload(legacy_payload).unwrap();
    let legacy_opts = CombineOptions::new()
        .with_bin_name("sr")
        .with_signal_processes(vec!["TT_22".to_string()]);
    let legacy_comb = build_combine_from_lock(&legacy_lock, Some(&reg), &legacy_opts).unwrap();
    let legacy_card = export_combine_datacard(&legacy_comb, &legacy_opts).unwrap();
    assert!(
        legacy_card.contains("# Warning:")
            && legacy_card.contains("legacy v0.1.0 residual")
            && legacy_card.contains("re-lock"),
        "expected legacy v0.1.0 residual warning comment in Combine datacard:\n{legacy_card}"
    );

    // LaTeX `<`, `>`, `|` escaping & automatic longtable for >12 visual rows!
    let esc = escape_latex("pT > 20 GeV | |eta| < 2.5");
    assert!(esc.contains("\\ensuremath{>}"));
    assert!(esc.contains("\\ensuremath{<}"));
    assert!(esc.contains("\\ensuremath{|}"));
    assert!(!esc
        .replace("\\ensuremath{<}", "")
        .replace("\\ensuremath{>}", "")
        .replace("\\ensuremath{|}", "")
        .chars()
        .any(|c| matches!(c, '<' | '>' | '|')));

    let mut big_toml =
        String::from("schema = \"xsec-analysis/0\"\n[defaults]\nsqrt_s_tev = 13.6\n");
    for era in ["Summer22", "Summer22EE"] {
        for idx in 0..10 {
            big_toml.push_str(&format!(
                "[[sample]]\nname = \"TT_proc_{idx}_{era}\"\ncampaign = \"{era}\"\nprocess = \"lhc-top@2026.12:ttbar\"\n"
            ));
        }
    }
    let big_manifest = AnalysisManifest::from_toml_str(&big_toml).unwrap();
    let big_lock = build_lock(&big_manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let big_tex = export_table(
        &big_lock,
        &LatexOptions::new().with_group_by(LatexGroupBy::Era),
    )
    .unwrap();
    assert!(
        big_tex.contains("\\begin{longtable}") && !big_tex.contains("\\begin{table}"),
        "20-sample 2-era table must auto-switch to longtable to prevent Float too large"
    );
}
