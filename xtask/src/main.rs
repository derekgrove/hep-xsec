#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("verify-packs") => {
            if let Err(err) = verify_packs() {
                eprintln!("xtask verify-packs failed: {err}");
                return ExitCode::FAILURE;
            }
            println!(
                "Verified {} bundled packs cleanly.",
                hep_xsec_data::ALL_PACKS.len()
            );
            ExitCode::SUCCESS
        }
        _ => {
            println!("xtask commands:");
            println!("  cargo run -p xtask -- verify-packs");
            ExitCode::SUCCESS
        }
    }
}

fn verify_packs() -> Result<(), Box<dyn std::error::Error>> {
    for bp in hep_xsec_data::ALL_PACKS {
        let pack = hep_xsec::Pack::from_toml_str(bp.content, |name| {
            bp.tables.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        })?;
        assert_eq!(pack.id, bp.id);
        assert_eq!(pack.edition, bp.edition);
    }
    Ok(())
}
