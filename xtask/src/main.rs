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
        assert_eq!(summary.packs.len(), 4);
        assert!(summary.total_data_bytes < verify::MAX_DATA_BYTES);
    }

    #[test]
    fn committed_json_schemas_match_generator() {
        let count = schemas::generate_schemas(true).expect("schemas must match generator");
        assert_eq!(count, 4);
    }

    #[test]
    fn yr4_br_totals_vh_scale_tags_and_ttw_pdf_are_physically_accurate() {
        use hep_xsec::{SqrtSGeV, TotalRule};
        use std::collections::BTreeMap;

        let reg = hep_xsec::bundled_registry().expect("bundled registry loads");
        let mh125 = BTreeMap::from([("m_h".to_string(), 125.00)]);

        // [P-B3] YR4 two-body BRs use total_rule = "given" with THU + hypot(PU_mq, PU_alphas)
        // while preserving thu/pu_mq/pu_alphas provenance breakdown.
        let (_, br_zz) = reg.resolve_br("lhc-higgs-wg:br_h_to_zz").unwrap();
        let (_, zz_unc) = br_zz.evaluate(&mh125).unwrap();
        assert_eq!(zz_unc.total_rule, TotalRule::Given);
        let zz_tot = zz_unc.total().unwrap();
        assert!((zz_tot.down - 0.0216).abs() < 1e-12);
        assert!((zz_tot.up - 0.0218).abs() < 1e-12);
        assert!(zz_unc.components.contains_key("thu"));
        assert!(zz_unc.components.contains_key("pu_mq"));
        assert!(zz_unc.components.contains_key("pu_alphas"));

        let (_, br_bb) = reg.resolve_br("lhc-higgs-wg:br_h_to_bb").unwrap();
        let (_, bb_unc) = br_bb.evaluate(&mh125).unwrap();
        assert_eq!(bb_unc.total_rule, TotalRule::Given);
        let bb_tot = bb_unc.total().unwrap();
        assert!((bb_tot.down - 0.0174).abs() < 1e-12);
        assert!((bb_tot.up - 0.0171).abs() < 1e-12);

        // [P-M1] WH/W+H/W-H share "higgs_wh_scale", while inclusive ZH uses "higgs_zh_scale".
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
                Some("higgs_zh_scale"),
                "zh at {e_tev} TeV must use higgs_zh_scale"
            );
        }

        // [P-M2] lhc-top:ttw includes published ±1.8% NNPDF3.1-luxqed PDF uncertainty.
        let ttw = reg
            .lookup(
                "lhc-top:ttw",
                SqrtSGeV::from_tev(13.0).unwrap(),
                &BTreeMap::new(),
            )
            .unwrap();
        let ttw_pdf = ttw
            .eval
            .unc
            .components
            .get("pdf")
            .expect("ttw must declare pdf uncertainty");
        assert!((ttw_pdf.down - 0.018).abs() < 1e-12);
        assert!((ttw_pdf.up - 0.018).abs() < 1e-12);
        assert_eq!(ttw_pdf.correlation.as_deref(), Some("nnpdf31_luxqed"));
    }
}
