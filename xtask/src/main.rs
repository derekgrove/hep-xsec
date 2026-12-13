#![forbid(unsafe_code)]

mod report;
mod schemas;
mod verify;

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("verify-packs") => match verify::run_verification() {
            Ok(summary) => {
                let procs: usize = summary.packs.iter().map(|p| p.pack.processes.len()).sum();
                let brs: usize = summary
                    .packs
                    .iter()
                    .map(|p| p.pack.branching_ratios.len())
                    .sum();
                let csvs: usize = summary.packs.iter().map(|p| p.csv_count).sum();
                println!(
                    "Verified {} bundled packs cleanly ({} processes, {} BRs, {} CSV tables; {} golden process + {} param + {} BR checks; {} bytes / {:.1} KB < 1.5 MB).",
                    summary.packs.len(),
                    procs,
                    brs,
                    csvs,
                    summary.golden_process_count,
                    summary.golden_param_count,
                    summary.golden_br_count,
                    summary.total_data_bytes,
                    (summary.total_data_bytes as f64) / 1024.0
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("xtask verify-packs failed: {err}");
                ExitCode::FAILURE
            }
        },
        Some("generate-schemas") => {
            let check_only = args.get(1).map(String::as_str) == Some("--check");
            if args.len() > 2 || (args.len() == 2 && !check_only) {
                eprintln!("Usage: cargo run -p xtask -- generate-schemas [--check]");
                return ExitCode::FAILURE;
            }
            match schemas::generate_schemas(check_only) {
                Ok(count) => {
                    if check_only {
                        println!("Verified {count} JSON Schemas in schemas/ are up to date.");
                    } else {
                        println!("Generated {count} JSON Schemas in schemas/.");
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("xtask generate-schemas failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("verification-report") => match report::write_verification_report() {
            Ok(path) => {
                println!("Generated verification report at {path}.");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("xtask verification-report failed: {err}");
                ExitCode::FAILURE
            }
        },
        _ => {
            println!("xtask commands:");
            println!("  cargo run -p xtask -- verify-packs");
            println!("  cargo run -p xtask -- generate-schemas [--check]");
            println!("  cargo run -p xtask -- verification-report");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_packs_and_provenance_verify_cleanly() {
        let summary = verify::run_verification().expect("verify-packs should pass");
        assert_eq!(summary.packs.len(), 6);
        assert!(summary.total_data_bytes < verify::MAX_DATA_BYTES);
    }

    #[test]
    fn committed_json_schemas_match_generator() {
        let count = schemas::generate_schemas(true).expect("schemas must match generator");
        assert_eq!(count, 6);
    }

    #[test]
    fn xsec_ledger_schema_matches_rust_serde_structs_and_all_refs_resolve() {
        use hep_xsec::{LedgerManifest, NormLedger};
        use serde_json::{json, Value};

        let root = verify::repo_root().expect("repo root");
        let schemas_dir = root.join("schemas");

        // 1. Verify every `$ref` in all 6 schemas resolves to an existing `$defs` entry.
        fn check_refs(val: &Value, defs: &serde_json::Map<String, Value>, file: &str) {
            match val {
                Value::Object(map) => {
                    if let Some(Value::String(r)) = map.get("$ref") {
                        let key = r.strip_prefix("#/$defs/").unwrap_or_else(|| {
                            panic!("{file}: unexpected $ref format '{r}'");
                        });
                        assert!(
                            defs.contains_key(key),
                            "{file}: dangling $ref '{r}' (not found in $defs)"
                        );
                    }
                    for v in map.values() {
                        check_refs(v, defs, file);
                    }
                }
                Value::Array(arr) => {
                    for v in arr {
                        check_refs(v, defs, file);
                    }
                }
                _ => {}
            }
        }

        for filename in [
            "xsec-pack-0.schema.json",
            "xsec-analysis-0.schema.json",
            "xsec-lock-0.schema.json",
            "xsec-export-0.schema.json",
            "xsec-ledger-0.schema.json",
            "xsec-reweight-0.schema.json",
        ] {
            let text = std::fs::read_to_string(schemas_dir.join(filename))
                .unwrap_or_else(|e| panic!("failed reading {filename}: {e}"));
            let doc: Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("invalid JSON in {filename}: {e}"));
            let defs = doc
                .get("$defs")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{filename} must define $defs"));
            check_refs(&doc, defs, filename);
        }

        // 2. Round-trip full LedgerManifest and NormLedger through Rust serde structs and verify
        //    every serialized key and required field matches xsec-ledger-0.schema.json.
        let ledger_schema_text =
            std::fs::read_to_string(schemas_dir.join("xsec-ledger-0.schema.json")).unwrap();
        let ledger_schema: Value = serde_json::from_str(&ledger_schema_text).unwrap();
        let defs = ledger_schema["$defs"].as_object().unwrap();

        fn assert_object_matches_def(
            instance: &Value,
            def_name: &str,
            defs: &serde_json::Map<String, Value>,
        ) {
            let obj = instance
                .as_object()
                .unwrap_or_else(|| panic!("{def_name}: expected JSON object"));
            let def = defs
                .get(def_name)
                .unwrap_or_else(|| panic!("missing $defs/{def_name}"));
            let props = def["properties"]
                .as_object()
                .unwrap_or_else(|| panic!("{def_name}: missing properties"));
            if let Some(req) = def.get("required").and_then(Value::as_array) {
                for r in req {
                    let key = r.as_str().unwrap();
                    assert!(
                        obj.contains_key(key),
                        "{def_name}: serialized Rust struct missing required schema key '{key}'"
                    );
                }
            }
            for (k, v) in obj {
                let prop_schema = props.get(k).unwrap_or_else(|| {
                    panic!("{def_name}: serialized key '{k}' not declared in schema properties")
                });
                if let Some(ref_str) = prop_schema.get("$ref").and_then(Value::as_str) {
                    let target = ref_str.strip_prefix("#/$defs/").unwrap();
                    if defs[target]["type"].as_str() == Some("object") {
                        assert_object_matches_def(v, target, defs);
                    }
                } else if let Some(add_ref) = prop_schema
                    .get("additionalProperties")
                    .and_then(|ap| ap.get("$ref"))
                    .and_then(Value::as_str)
                {
                    let target = add_ref.strip_prefix("#/$defs/").unwrap();
                    if defs[target]["type"].as_str() == Some("object") {
                        for child in v.as_object().unwrap().values() {
                            assert_object_matches_def(child, target, defs);
                        }
                    }
                } else if let Some(item_ref) = prop_schema
                    .get("items")
                    .and_then(|it| it.get("$ref"))
                    .and_then(Value::as_str)
                {
                    let target = item_ref.strip_prefix("#/$defs/").unwrap();
                    if defs[target]["type"].as_str() == Some("object") {
                        for child in v.as_array().unwrap() {
                            assert_object_matches_def(child, target, defs);
                        }
                    }
                }
            }
        }

        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let manifest_val = json!({
            "schema": "xsec-ledger/0",
            "lock_sha256": sha,
            "lumi": 138.0,
            "lumi_unit": "inv_fb",
            "eras": {
                "Summer22EE": { "lumi": 26.67, "unit": "inv_fb", "sqrt_s_tev": 13.6 }
            },
            "lints": { "XS020": "deny", "XS021": "warn", "XS022": "deny", "XS023": "warn", "XS024": "info" },
            "suppress": [{ "rule": "XS021", "reason": "verified unit weights", "sample": "TTto2L2Nu" }],
            "sample": [{
                "name": "TTto2L2Nu",
                "era": "Summer22EE",
                "sum_gen_weights": 4.2e7,
                "n_events_raw": 100_000_000u64,
                "f_neg": 0.29,
                "n_eff": 1.8e7,
                "sum_gen_weights_sq": 9.8e7,
                "input_digest": sha,
                "signed_norm_policy": "algebraic_signed"
            }]
        });
        let manifest: LedgerManifest =
            serde_json::from_value(manifest_val).expect("LedgerManifest deserializes");
        let manifest_rt = serde_json::to_value(&manifest).unwrap();
        assert_object_matches_def(&manifest_rt, "LedgerManifest", defs);

        let ledger_val = json!({
            "schema": "xsec-ledger/0",
            "ledger_sha256": sha,
            "payload": {
                "schema": "xsec-ledger/0",
                "lock_sha256": sha,
                "packs": {
                    "lhc-top@2026.12": {
                        "license": "LicenseRef-LHCTopWG-Mixed",
                        "sha256": sha
                    }
                },
                "eras_inv_pb": { "Summer22EE": 26670.0 },
                "samples": {
                    "TTto2L2Nu": {
                        "name": "TTto2L2Nu",
                        "dataset": "/TTto2L2Nu/Run3Summer22EE/NANOAODSIM",
                        "era": "Summer22EE",
                        "campaign": "Summer22EE",
                        "sqrt_s_gev": 13600,
                        "process": "lhc-top:ttbar@2026.12",
                        "params": { "m_top": 172.5 },
                        "xsec_pb": 97.6,
                        "lumi_inv_pb": 26670.0,
                        "sum_gen_weights": 4.2e7,
                        "n_events_raw": 100_000_000u64,
                        "f_neg": 0.29,
                        "n_eff": 1.8e7,
                        "sum_gen_weights_sq": 9.8e7,
                        "mc_stat_yield": 613.5300,
                        "mc_stat_rel": 0.0002357023,
                        "input_digest": sha,
                        "lumi_weight": { "value": 0.0619759, "signed": false },
                        "expected_yield": 2602992.0,
                        "signed": false,
                        "signed_norm_policy": "algebraic_signed",
                        "unc": {
                            "total_rule": "quadrature",
                            "given_total": { "down": 0.052, "up": 0.045 },
                            "components": {
                                "scale": {
                                    "down": 0.035,
                                    "up": 0.024,
                                    "correlation": "ttbar_scale"
                                }
                            }
                        },
                        "total_yield_shift": {
                            "down_yield": 2467636.4,
                            "up_yield": 2720126.6,
                            "down_rel": 0.052,
                            "up_rel": 0.045
                        },
                        "component_yield_shifts": {
                            "scale": {
                                "down_yield": 2511887.3,
                                "up_yield": 2665463.8,
                                "down_rel": 0.035,
                                "up_rel": 0.024
                            }
                        },
                        "refs": ["LHCTopWG:TtbarNNLO"]
                    }
                },
                "total_expected_yield": 2602992.0,
                "total_mc_stat_yield": 613.5300,
                "correlated_yield_shifts": {
                    "ttbar_scale": {
                        "tag": "ttbar_scale",
                        "samples": ["TTto2L2Nu"],
                        "nominal_yield": 2602992.0,
                        "down_yield": 2511887.3,
                        "up_yield": 2665463.8,
                        "down_abs": 91104.7,
                        "up_abs": 62471.8,
                        "down_rel": 0.035,
                        "up_rel": 0.024
                    }
                },
                "total_correlated_yield_shift": {
                    "down_yield": 2467636.4,
                    "up_yield": 2720126.6,
                    "down_rel": 0.052,
                    "up_rel": 0.045
                },
                "suppressed_lints": [{
                    "code": "XS021",
                    "rule": "NON_UNIFORM_WEIGHT_SUM_EQUALS_RAW",
                    "sample": "TTto2L2Nu",
                    "reason": "verified unit weights"
                }]
            },
            "meta": { "generator": "xtask-test" }
        });
        let ledger: NormLedger =
            serde_json::from_value(ledger_val).expect("NormLedger deserializes");
        let ledger_rt = serde_json::to_value(&ledger).unwrap();
        assert_object_matches_def(&ledger_rt, "NormLedger", defs);

        // 3. Round-trip ReweightPlan against xsec-reweight-0.schema.json.
        let rw_schema_text =
            std::fs::read_to_string(schemas_dir.join("xsec-reweight-0.schema.json")).unwrap();
        let rw_schema: Value = serde_json::from_str(&rw_schema_text).unwrap();
        let rw_defs = rw_schema["$defs"].as_object().unwrap();
        let sha_b = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let rw_payload_val = json!({
            "schema": "xsec-reweight/0",
            "kind": "ledger_weight",
            "old_sha256": sha,
            "new_sha256": sha_b,
            "entries": {
                "TTto2L2Nu_renamed": {
                    "name": "TTto2L2Nu_renamed",
                    "old_name": "TTto2L2Nu",
                    "status": "safe",
                    "old_value": 100.0,
                    "new_value": 105.0,
                    "scale_factor": 1.05,
                    "must_reskim": false,
                    "notes": ["anchor edition updated", "renamed from TTto2L2Nu via dataset match"],
                    "acknowledged": ["trust_sample_names"]
                },
                "DYJets": {
                    "name": "DYJets",
                    "status": "must_reskim",
                    "old_value": 10.0,
                    "new_value": 10.2,
                    "must_reskim": true,
                    "reasons": [{
                        "kind": "input_digest_changed",
                        "old": sha,
                        "new": sha_b
                    }]
                }
            },
            "any_must_reskim": true,
            "blocked_samples": ["DYJets"],
            "acknowledged": ["trust_sample_names"]
        });
        let rw_payload: hep_xsec::ReweightPayload =
            serde_json::from_value(rw_payload_val).expect("ReweightPayload deserializes");
        let rw_plan = hep_xsec::ReweightPlan::from_payload(rw_payload).unwrap();
        let rw_rt = serde_json::to_value(&rw_plan).unwrap();
        assert_object_matches_def(&rw_rt["payload"], "ReweightPayload", rw_defs);
    }

    #[test]
    fn bibtex_latex_hygiene_rejects_bare_subscripts_and_accepts_math_mode() {
        let bad = r#"@article{Bad:2025,
  title = {Cross section through O(alpha_s^4)},
  year  = {2025}
}"#;
        assert!(verify::check_bibtex_latex_hygiene(bad).is_err());

        let good = r#"@article{Good:2025,
  title = {Cross section through {$\mathcal{O}(\alpha_s^4)$}},
  url   = {https://example.org/with_underscore^caret},
  howpublished = {\url{https://twiki.cern.ch/LHCPhysics/Test_Page}},
  year  = {2025}
}"#;
        assert!(verify::check_bibtex_latex_hygiene(good).is_ok());
    }

    #[test]
    fn audit_fixes_packs_physics_and_provenance_invariants() {
        use hep_xsec::{
            build_lock, AnalysisManifest, EwTreatment, IncludeKind, LockOptions, SqrtSGeV,
            TotalRule,
        };
        use std::collections::BTreeMap;

        let reg = hep_xsec::bundled_registry().expect("bundled registry loads");
        let mh125 = BTreeMap::from([("m_h".to_string(), 125.00)]);

        // 1. YR4 two-body BRs use total_rule = "given" with THU + hypot(PU_mq, PU_alphas).
        let (_, br_zz) = reg.resolve_br("lhc-higgs-wg:br_h_to_zz").unwrap();
        let (_, zz_unc) = br_zz.evaluate(&mh125).unwrap();
        assert_eq!(zz_unc.total_rule, TotalRule::Given);
        let zz_tot = zz_unc.total().unwrap();
        assert!((zz_tot.down - 0.0216).abs() < 1e-12);
        assert!((zz_tot.up - 0.0218).abs() < 1e-12);
        assert!(zz_unc.components.contains_key("thu"));
        assert!(zz_unc.components.contains_key("pu_mq"));
        assert!(zz_unc.components.contains_key("pu_alphas"));

        // 2. WH/W+H/W-H share "higgs_wh_scale"; ZH uses "higgs_zh_scale" AND includes subprocess ggzh;
        //    ttH uses additive EW; ggF uses `thu` (`higgs_ggf_thu`) instead of `scale`.
        for e_tev in [13.0, 13.6] {
            let e = SqrtSGeV::from_tev(e_tev).unwrap();
            for slug in ["wh", "wph", "wmh"] {
                let res = reg
                    .lookup(&format!("lhc-higgs-wg:{slug}"), e, &mh125)
                    .unwrap();
                assert_eq!(
                    res.eval.unc.components["scale"].correlation.as_deref(),
                    Some("higgs_wh_scale"),
                    "{slug} at {e_tev} TeV must use higgs_wh_scale"
                );
            }
            let zh = reg.lookup("lhc-higgs-wg:zh", e, &mh125).unwrap();
            assert_eq!(
                zh.eval.unc.components["scale"].correlation.as_deref(),
                Some("higgs_zh_scale")
            );
            assert!(zh.process.includes.iter().any(|t| {
                t.kind == IncludeKind::Subprocess
                    && t.detail.as_deref() == Some("lhc-higgs-wg:ggzh")
            }));

            let tth = reg.lookup("lhc-higgs-wg:tth", e, &mh125).unwrap();
            assert_eq!(tth.process.ew, EwTreatment::IncludedAdditive);

            let ggf = reg.lookup("lhc-higgs-wg:ggf", e, &mh125).unwrap();
            assert!(ggf.eval.unc.components.contains_key("thu"));
            assert!(!ggf.eval.unc.components.contains_key("scale"));
            assert_eq!(
                ggf.eval.unc.components["thu"].correlation.as_deref(),
                Some("higgs_ggf_thu")
            );
        }

        // 3. Binding both inclusive `zh` and `ggzh` triggers XS014 automatically.
        let overlap_manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.0 }

[[sample]]
name = "ZH_incl"
process = "lhc-higgs-wg:zh"
allow_lints = [{ rule = "XS010", reason = "test" }]

[[sample]]
name = "ggZH_sub"
process = "lhc-higgs-wg:ggzh"
allow_lints = [{ rule = "XS010", reason = "test" }]
"#,
        )
        .unwrap();
        let overlap_res = build_lock(&overlap_manifest, &reg, LockOptions::default()).unwrap();
        assert!(
            overlap_res
                .lint_report
                .diagnostics
                .iter()
                .any(|d| d.code == "XS014"),
            "binding zh + ggzh must trigger XS014"
        );

        // 4. lhc-top-rare@2025.05: ttw & tttt use exact INSPIRE keys and CC-BY-4.0.
        let ttw = reg
            .lookup(
                "lhc-top-rare:ttw",
                SqrtSGeV::from_tev(13.0).unwrap(),
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(ttw.pack.edition, "2025.05");
        assert_eq!(ttw.pack.license, "CC-BY-4.0");
        assert_eq!(ttw.process.source, "Buonocore:2023ljm");
        let ttw_pdf = ttw
            .eval
            .unc
            .components
            .get("pdf")
            .expect("ttw must declare pdf uncertainty");
        assert!((ttw_pdf.down - 0.018).abs() < 1e-12);
        assert_eq!(ttw_pdf.correlation.as_deref(), Some("nnpdf31_luxqed"));

        let tttt = reg
            .lookup(
                "lhc-top-rare:tttt",
                SqrtSGeV::from_tev(13.6).unwrap(),
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(tttt.process.source, "vanBeekveld:2025ghw");

        // 5. lhc-top@2026.12: honest mixed license, ATL-PHYS-PUB-2025-035 for single-top,
        //    ttbar_mt_scan removed.
        let st = reg
            .lookup(
                "lhc-top:single_top_tchan",
                SqrtSGeV::from_tev(13.6).unwrap(),
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(st.pack.edition, "2026.12");
        assert_eq!(st.pack.license, "LicenseRef-LHCTopWG-Mixed");
        assert_eq!(st.process.source, "ATLAS:2025stp");
        assert!(reg
            .lookup(
                "lhc-top:ttbar_mt_scan",
                SqrtSGeV::from_tev(13.0).unwrap(),
                &BTreeMap::from([("m_top".to_string(), 172.5)])
            )
            .is_err());

        // 6. pdg-br@2026: z_to_nunu unc = 0.00055, t_to_wq removed.
        let (_, z_nunu) = reg.resolve_br("pdg-br:z_to_nunu").unwrap();
        let (v_nunu, u_nunu) = z_nunu.evaluate(&BTreeMap::new()).unwrap();
        let abs_unc = v_nunu * u_nunu.total().unwrap().down;
        assert!((abs_unc - 0.00055).abs() < 1e-12);
        assert!(reg.resolve_br("pdg-br:t_to_wq").is_err());

        // 7. Scoped supersession: unpinned `lhc-higgs-wg:ggf` auto-resolves to `r5-2026` (CC-BY-4.0)
        //    at 13.0, 13.6, and 14.0 TeV, while `lhc-higgs-wg:br_h_to_4l` resolves to `yr4` with zero
        //    XS017; explicit `lhc-higgs-wg@interim-2024:ggf` pin triggers XS017 citing arXiv:2611.26281!
        let mh12509 = BTreeMap::from([("m_h".to_string(), 125.09)]);
        for (e_tev, expected_ggf_pb) in [(13.0, 47.98_f64), (13.6, 51.60), (14.0, 54.03)] {
            let e = SqrtSGeV::from_tev(e_tev).unwrap();
            let ggf_r5 = reg.lookup("lhc-higgs-wg:ggf", e, &mh12509).unwrap();
            assert_eq!(ggf_r5.pack.edition, "r5-2026");
            assert_eq!(ggf_r5.pack.license, "CC-BY-4.0");
            assert_eq!(ggf_r5.eval.xsec.pb().to_bits(), expected_ggf_pb.to_bits());
            assert_eq!(ggf_r5.eval.unc.total_rule, TotalRule::Given);
            assert_eq!(
                ggf_r5.eval.unc.components["thu"].correlation.as_deref(),
                Some("higgs_ggf_thu")
            );
            assert_eq!(
                ggf_r5.eval.unc.components["pdf_th"].correlation.as_deref(),
                Some("higgs_ggf_thu")
            );
            assert_eq!(
                ggf_r5.eval.unc.components["pdf"].correlation.as_deref(),
                Some("pdf_Higgs_gg")
            );
            if e_tev != 14.0 {
                assert!(
                    !ggf_r5.auto_resolved_from.is_empty(),
                    "unpinned ggf at {e_tev} TeV should report auto_resolved_from superseded edition"
                );
            }
        }

        let r5_with_br_manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.09 }

[[sample]]
name = "ggF_H4l_R5"
process = "lhc-higgs-wg:ggf"
br = ["lhc-higgs-wg:br_h_to_4l"]
generator = { xsec_pb = 0.00646, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        let r5_res = build_lock(&r5_with_br_manifest, &reg, LockOptions::default()).unwrap();
        assert_eq!(
            r5_res.lock.payload.samples["ggF_H4l_R5"].process.as_deref(),
            Some("lhc-higgs-wg:ggf@r5-2026")
        );
        assert!(
            r5_res
                .lock
                .payload
                .packs
                .contains_key("lhc-higgs-wg@r5-2026")
                && r5_res.lock.payload.packs.contains_key("lhc-higgs-wg@yr4"),
            "ggF from r5-2026 + BR from yr4 must pin both packs"
        );
        assert!(
            !r5_res
                .lint_report
                .diagnostics
                .iter()
                .any(|d| d.code == "XS017"),
            "unpinned ggF (r5-2026) + YR4 BR must NOT trigger XS017"
        );

        let pinned_legacy_manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.09 }

[[sample]]
name = "ggF_interim"
process = "lhc-higgs-wg@interim-2024:ggf"
allow_lints = [{ rule = "XS010", reason = "test" }]
"#,
        )
        .unwrap();
        let pinned_legacy_res =
            build_lock(&pinned_legacy_manifest, &reg, LockOptions::default()).unwrap();
        assert_eq!(
            pinned_legacy_res.lock.payload.samples["ggF_interim"]
                .process
                .as_deref(),
            Some("lhc-higgs-wg:ggf@interim-2024")
        );
        assert!(
            pinned_legacy_res
                .lint_report
                .diagnostics
                .iter()
                .any(|d| d.code == "XS017" && d.message.contains("arXiv:2611.26281")),
            "pinned lhc-higgs-wg@interim-2024:ggf must trigger XS017 citing arXiv:2611.26281"
        );
    }
}
