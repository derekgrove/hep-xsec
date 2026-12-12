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
}
