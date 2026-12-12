#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::process::ExitCode;

use hep_xsec::{SqrtSGeV, XsecError};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args[0].as_str() {
        "packs" => {
            #[cfg(feature = "bundled-packs")]
            {
                for bp in hep_xsec_data::ALL_PACKS {
                    let status = bp
                        .superseded_by
                        .map(|s| format!(" (superseded by {s})"))
                        .unwrap_or_default();
                    println!("{}@{}{status}", bp.id, bp.edition);
                }
                Ok(())
            }
            #[cfg(not(feature = "bundled-packs"))]
            {
                Err("hep-xsec built without 'bundled-packs' feature".into())
            }
        }
        "lookup" => {
            #[cfg(feature = "bundled-packs")]
            {
                let process = args
                    .get(1)
                    .ok_or("usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...]")?;
                let mut sqrt_s_tev: Option<f64> = None;
                let mut params: BTreeMap<String, f64> = BTreeMap::new();
                let mut i = 2;
                while i < args.len() {
                    match args[i].as_str() {
                        "--sqrt-s" => {
                            let val = args.get(i + 1).ok_or("--sqrt-s requires a value in TeV")?;
                            sqrt_s_tev = Some(val.parse()?);
                            i += 2;
                        }
                        "--param" => {
                            let kv = args.get(i + 1).ok_or("--param requires key=value")?;
                            let (k, v) = kv
                                .split_once('=')
                                .ok_or("--param must be formatted as key=value")?;
                            params.insert(k.to_string(), v.parse()?);
                            i += 2;
                        }
                        other => return Err(format!("unknown argument '{other}'").into()),
                    }
                }
                let e = SqrtSGeV::from_tev(sqrt_s_tev.ok_or("missing required --sqrt-s <TeV>")?)?;
                let reg = hep_xsec::bundled_registry()?;
                let out = reg.lookup(process, e, &params)?;
                let tot = out.eval.unc.total()?;
                println!(
                    "{}@{} ({} TeV): {:.6} pb ({:.3} fb)  +{:.2}% / -{:.2}%  [{}]",
                    out.process.id,
                    out.process.edition,
                    out.process.sqrt_s.tev(),
                    out.eval.xsec.pb(),
                    out.eval.xsec.fb(),
                    tot.up * 100.0,
                    tot.down * 100.0,
                    out.process.order.label
                );
                Ok(())
            }
            #[cfg(not(feature = "bundled-packs"))]
            {
                Err("hep-xsec built without 'bundled-packs' feature".into())
            }
        }
        other => Err(Box::new(XsecError::InvalidAnalysis(format!(
            "unknown subcommand '{other}' (Phase 0 supports: packs, lookup)"
        )))),
    }
}

fn print_usage() {
    println!("hep-xsec (Phase 0 scaffold)");
    println!("Usage:");
    println!("  hep-xsec packs");
    println!("  hep-xsec lookup <process> --sqrt-s <TeV> [--param key=val ...]");
}
