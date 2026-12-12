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
        assert_eq!(summary.packs.len(), 5);
        assert!(summary.total_data_bytes < verify::MAX_DATA_BYTES);
    }

    #[test]
    fn committed_json_schemas_match_generator() {
        let count = schemas::generate_schemas(true).expect("schemas must match generator");
        assert_eq!(count, 4);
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

        // 7. XS017 cites arXiv:2611.26281 for production xsec use, NOT for YR4 BR-only use!
        let br_only_manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.0 }

[[sample]]
name = "GenHZZ"
br = ["lhc-higgs-wg:br_h_to_4e"]
generator = { xsec_pb = 50.0, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        let br_only_res = build_lock(&br_only_manifest, &reg, LockOptions::default()).unwrap();
        assert!(
            !br_only_res
                .lint_report
                .diagnostics
                .iter()
                .any(|d| d.code == "XS017"),
            "YR4 BR-only use must NOT trigger XS017"
        );
        assert!(
            overlap_res
                .lint_report
                .diagnostics
                .iter()
                .any(|d| d.code == "XS017" && d.message.contains("arXiv:2611.26281")),
            "Higgs production xsec use must trigger XS017 citing arXiv:2611.26281"
        );
    }
}
