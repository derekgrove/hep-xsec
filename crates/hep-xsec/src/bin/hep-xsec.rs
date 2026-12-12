#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use hep_xsec::diff::{diff_locks, DiffFormat};
use hep_xsec::export::{
    export_bibtex, export_csv, export_csv_resolved, export_json, export_json_resolved,
    export_table, export_table_resolved, LatexGroupBy, LatexOptions, LatexTableFormat, LatexUnits,
};
use hep_xsec::import::{
    audit_table_against_lock, check_table_str, import_susy_wg_json, parse_xsdb_json, GenXSecReport,
    PmgDatabase, SusyWgFormat, TableFormat,
};
use hep_xsec::{
    build_lock, AnalysisManifest, LintLevel, LockFile, LockOptions, MatchingScheme, Pack,
    PackRegistry, SqrtSGeV, TotalRule, XsecError,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("hep-xsec {VERSION}");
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
        "packs" => cmd_packs(&args[1..]),
        "lookup" => cmd_lookup(&args[1..]),
        "lock" => cmd_lock(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "export" => cmd_export(&args[1..]),
        "table" => cmd_table(&args[1..]),
        "import" => cmd_import(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        other => Err(Box::new(XsecError::InvalidAnalysis(format!(
            "unknown subcommand '{other}' (run 'hep-xsec --help' for usage)"
        )))),
    }
}

// ============================================================================
// Subcommand: packs [list | show <id[@edition]>]
// ============================================================================

fn cmd_packs(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!("Usage:");
        println!("  hep-xsec packs [list] [--pack <path.toml|json> ...] [--json]");
        println!("  hep-xsec packs show <id[@edition]> [--pack <path.toml|json> ...] [--json]");
        return Ok(());
    }

    let (sub, rest) = match args.first().map(String::as_str) {
        None => ("list", &[][..]),
        Some("list") => ("list", &args[1..]),
        Some("show") => ("show", &args[1..]),
        Some(flag) if flag.starts_with('-') => ("list", args),
        Some(other) => {
            return Err(
                format!("unknown 'packs' action '{other}' (expected 'list' or 'show')").into(),
            )
        }
    };

    let mut pack_paths = Vec::new();
    let mut target: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < rest.len() {
        if let Some((val, step)) = take_flag_value(rest, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if rest[i] == "--json" {
            as_json = true;
            i += 1;
        } else if matches!(rest[i].as_str(), "-h" | "--help") {
            println!("Usage:");
            println!("  hep-xsec packs [list] [--pack <path.toml|json> ...] [--json]");
            println!("  hep-xsec packs show <id[@edition]> [--pack <path.toml|json> ...] [--json]");
            return Ok(());
        } else if rest[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'packs {sub}'", rest[i]).into());
        } else if sub == "show" && target.is_none() {
            target = Some(rest[i].clone());
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", rest[i]).into());
        }
    }

    let reg = build_registry(&pack_paths)?;

    match sub {
        "list" => {
            if as_json {
                let items: Vec<serde_json::Value> =
                    reg.mounted_packs().map(pack_summary_json).collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            for pack in reg.mounted_packs() {
                let status = pack
                    .superseded_by
                    .as_deref()
                    .map(|s| format!(" (superseded by {s})"))
                    .unwrap_or_default();
                println!(
                    "{}@{}  [{}]  ({} processes, {} BRs){status}",
                    pack.id,
                    pack.edition,
                    pack.license,
                    pack.processes.len(),
                    pack.branching_ratios.len()
                );
            }
            Ok(())
        }
        "show" => {
            let query = target.ok_or("usage: hep-xsec packs show <id[@edition]>")?;
            let (want_id, want_ed) = match query.split_once('@') {
                Some((id, ed)) => (id, Some(ed)),
                None => (query.as_str(), None),
            };
            let matches: Vec<&Pack> = reg
                .mounted_packs()
                .filter(|p| p.id == want_id && want_ed.is_none_or(|e| p.edition == e))
                .collect();
            if matches.is_empty() {
                return Err(format!("no mounted pack matching '{query}'").into());
            }
            if as_json {
                let items: Vec<serde_json::Value> =
                    matches.into_iter().map(pack_summary_json).collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            for (idx, pack) in matches.iter().enumerate() {
                if idx > 0 {
                    println!();
                }
                print_pack_details(pack);
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn pack_summary_json(pack: &Pack) -> serde_json::Value {
    let process_ids: Vec<String> = pack
        .processes
        .iter()
        .map(|p| p.id.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let br_ids: Vec<String> = pack
        .branching_ratios
        .iter()
        .map(|b| b.id.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    serde_json::json!({
        "id": pack.id,
        "edition": pack.edition,
        "license": pack.license,
        "superseded_by": pack.superseded_by,
        "process_count": pack.processes.len(),
        "br_count": pack.branching_ratios.len(),
        "process_ids": process_ids,
        "br_ids": br_ids,
    })
}

fn total_rule_str(rule: TotalRule) -> &'static str {
    match rule {
        TotalRule::Quadrature => "quadrature",
        TotalRule::Linear => "linear",
        TotalRule::Envelope => "envelope",
        TotalRule::Given => "given",
        _ => "unknown",
    }
}

fn print_pack_details(pack: &Pack) {
    println!("Pack:      {}@{}", pack.id, pack.edition);
    println!("Schema:    {}", pack.schema);
    println!("License:   {}", pack.license);
    if let Some(sup) = &pack.superseded_by {
        println!("Status:    superseded by {sup}");
    }
    println!("Sources ({}):", pack.sources.len());
    for src in pack.sources.values() {
        let mut meta = Vec::new();
        if let Some(doi) = &src.doi {
            meta.push(format!("doi:{doi}"));
        }
        if let Some(arxiv) = &src.arxiv {
            meta.push(format!("arXiv:{arxiv}"));
        }
        if let Some(url) = src.url.as_deref().or(src.see_also.as_deref()) {
            meta.push(url.to_string());
        }
        let suffix = if meta.is_empty() {
            String::new()
        } else {
            format!("  ({})", meta.join(", "))
        };
        println!("  - {}{suffix}", src.key);
    }
    println!("Processes ({}):", pack.processes.len());
    for proc in &pack.processes {
        let axes = proc.axis_names();
        let axes_str = if axes.is_empty() {
            "scalar".to_string()
        } else {
            format!("axes=[{}]", axes.join(", "))
        };
        let alias_str = if proc.aliases.is_empty() {
            String::new()
        } else {
            format!("  aliases=[{}]", proc.aliases.join(", "))
        };
        println!(
            "  - {}  ({} TeV, {}, {}, source={}){alias_str}",
            proc.id,
            proc.sqrt_s.tev(),
            proc.order.label,
            axes_str,
            proc.source
        );
    }
    if !pack.branching_ratios.is_empty() {
        println!("Branching ratios ({}):", pack.branching_ratios.len());
        for br in &pack.branching_ratios {
            println!("  - {}  (source={})", br.id, br.source);
        }
    }
}

// ============================================================================
// Subcommand: lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack ...]
// ============================================================================

fn cmd_lookup(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "Usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--json]"
        );
        return Ok(());
    }

    let mut process: Option<String> = None;
    let mut sqrt_s_tev: Option<f64> = None;
    let mut params: BTreeMap<String, f64> = BTreeMap::new();
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value(args, i, "--sqrt-s")? {
            sqrt_s_tev = Some(
                val.parse()
                    .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?,
            );
            i += step;
        } else if let Some((kv, step)) = take_flag_value(args, i, "--param")? {
            let (k, v) = kv
                .split_once('=')
                .ok_or("--param must be formatted as key=value")?;
            let parsed: f64 = v
                .parse()
                .map_err(|_| format!("invalid numeric value '{v}' for --param '{k}'"))?;
            params.insert(k.to_string(), parsed);
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if args[i] == "--json" {
            as_json = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!(
                "Usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--json]"
            );
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'lookup'", args[i]).into());
        } else if process.is_none() {
            process = Some(args[i].clone());
            i += 1;
        } else {
            return Err(format!("unexpected argument '{}'", args[i]).into());
        }
    }

    let proc_query =
        process.ok_or("usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...]")?;
    let e = SqrtSGeV::from_tev(sqrt_s_tev.ok_or("missing required --sqrt-s <TeV>")?)?;
    let reg = build_registry(&pack_paths)?;
    let out = reg.lookup(&proc_query, e, &params)?;
    let tot = out.eval.unc.total()?;

    if as_json {
        let obj = serde_json::json!({
            "process": out.process.id.to_string(),
            "edition": out.process.edition,
            "sqrt_s_tev": out.process.sqrt_s.tev(),
            "pb": out.eval.xsec.pb(),
            "fb": out.eval.xsec.fb(),
            "nb": out.eval.xsec.nb(),
            "mb": out.eval.xsec.mb(),
            "unc_down_rel": tot.down,
            "unc_up_rel": tot.up,
            "total_rule": total_rule_str(out.eval.unc.total_rule),
            "order_label": out.process.order.label,
            "exact_node": out.eval.exact_node,
            "interp_err_pb": out.eval.interp_err_pb,
            "source": out.process.source,
            "refs": vec![out.process.source.clone()],
        });
        println!("{}", serde_json::to_string_pretty(&obj)?);
        return Ok(());
    }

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
    if !out.eval.exact_node {
        if let Some(err_pb) = out.eval.interp_err_pb {
            println!("  interpolated (est. |PCHIP - linear| = {err_pb:.3e} pb)");
        } else {
            println!("  interpolated (off-node)");
        }
    }
    if !out.eval.unc.components.is_empty() {
        let parts: Vec<String> = out
            .eval
            .unc
            .components
            .iter()
            .map(|(k, c)| format!("{k}=+{:.2}%/-{:.2}%", c.up * 100.0, c.down * 100.0))
            .collect();
        println!(
            "  components ({:?}): {}",
            out.eval.unc.total_rule,
            parts.join(", ")
        );
    }
    println!("  source: {}", out.process.source);
    Ok(())
}

// ============================================================================
// Subcommand: lock [xsec.toml] [-o xsec.lock.json] [--pack ...] [--strict] [--explain] [--lint-json]
// ============================================================================

fn cmd_lock(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut input_path: Option<PathBuf> = None;
    let mut output_path = PathBuf::from("xsec.lock.json");
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut strict = false;
    let mut explain = false;
    let mut lint_json = false;
    let mut canonical = false;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            output_path = PathBuf::from(val);
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if args[i] == "--strict" {
            strict = true;
            i += 1;
        } else if args[i] == "--explain" {
            explain = true;
            i += 1;
        } else if args[i] == "--lint-json" {
            lint_json = true;
            i += 1;
        } else if args[i] == "--canonical" {
            canonical = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!(
                "Usage: hep-xsec lock [xsec.toml] [-o xsec.lock.json|-] [--pack <path> ...] [--strict] [--explain] [--lint-json] [--canonical]"
            );
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'lock'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let manifest_path = input_path.unwrap_or_else(|| PathBuf::from("xsec.toml"));
    let manifest_text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read '{}': {e}", manifest_path.display()))?;
    let manifest = AnalysisManifest::from_toml_str(&manifest_text)?;

    // Mount all local overlay pack files declared in `manifest.overlays`, rejecting path traversal
    // and failing loudly if any declared overlay is missing.
    let manifest_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut all_pack_paths = Vec::new();
    for overlay in &manifest.overlays {
        validate_relative_subpath(overlay, &manifest_path, "overlay")?;
        let candidate = manifest_dir.join(overlay);
        if !candidate.is_file() {
            return Err(format!(
                "manifest '{}' declares overlay '{}', which does not exist at '{}'",
                manifest_path.display(),
                overlay,
                candidate.display()
            )
            .into());
        }
        all_pack_paths.push(candidate);
    }
    all_pack_paths.extend(pack_paths);

    let reg = build_registry(&all_pack_paths)?;
    let opts = LockOptions::new().with_strict(strict);
    let result = build_lock(&manifest, &reg, opts)?;
    let to_stdout = output_path.as_os_str() == "-";

    if lint_json {
        let json = result.lint_report.to_json_pretty()?;
        if to_stdout {
            eprintln!("{json}");
        } else {
            println!("{json}");
        }
    } else {
        for diag in &result.lint_report.diagnostics {
            let lvl = match diag.level {
                LintLevel::Deny => "DENY",
                LintLevel::Warn => "WARN",
                LintLevel::Info => "INFO",
                LintLevel::Allow => "ALLOW",
                _ => "UNKNOWN",
            };
            let sample_tag = diag
                .sample
                .as_deref()
                .map(|s| format!(" [{s}]"))
                .unwrap_or_default();
            eprintln!(
                "[{lvl}] {} ({}){sample_tag}: {}",
                diag.code, diag.rule, diag.message
            );
        }
        if !result.lint_report.suppressed.is_empty() {
            eprintln!("Suppressed lints: {}", result.lint_report.suppressed.len());
        }
    }

    if explain {
        let explanation = format_lock_explain(&result.lock);
        if lint_json || to_stdout {
            eprint!("{explanation}");
        } else {
            print!("{explanation}");
        }
    }

    let denied = result.lint_report.denied_count();
    if denied > 0 {
        return Err(Box::new(XsecError::LintDenied { denied }));
    }

    let lock_json = if canonical {
        result.lock.to_canonical_json()?
    } else {
        let mut pretty = result.lock.to_pretty_json()?;
        pretty.push('\n');
        pretty
    };
    if to_stdout {
        print!("{lock_json}");
        return Ok(());
    }
    write_output_file(&output_path, &lock_json)?;
    let short8: String = result.lock.lock_sha256.chars().take(8).collect();
    let msg = format!(
        "Wrote {} ({} samples, sha256={short8})",
        output_path.display(),
        result.lock.payload.samples.len()
    );
    if lint_json {
        eprintln!("{msg}");
    } else {
        println!("{msg}");
    }
    Ok(())
}

fn format_lock_explain(lock: &LockFile) -> String {
    let mut out = String::new();
    let _ = writeln!(&mut out, "Factor breakdown (lock {}):", lock.lock_sha256);
    for s in lock.payload.samples.values() {
        let proc = s.process.as_deref().unwrap_or("generator-anchored");
        let xs = s
            .xsec_pb
            .map(|v| format!("{v:.6} pb"))
            .unwrap_or_else(|| "deferred (off-node)".to_string());
        let _ = writeln!(
            &mut out,
            "  {} ({} TeV, {proc}) => {xs}",
            s.name,
            f64::from(s.sqrt_s_gev) / 1000.0
        );
        if let Some(f) = &s.factors {
            let _ = writeln!(
                &mut out,
                "      anchor={:.6} pb, br={:.6}, filter_eff={:.6}, mult={:.4}, k={:.4}, k_ew={:.4}",
                f.anchor_pb, f.br, f.filter_eff, f.multiplicity, f.k_factor, f.k_ew
            );
        }
        if let Some(g) = s.generator_xsec_pb {
            let ik = s
                .implied_k
                .map(|k| format!(", implied_k={k:.4}"))
                .unwrap_or_default();
            let _ = writeln!(&mut out, "      generator={g:.6} pb{ik}");
        }
        if s.overridden {
            let reason = s.override_reason.as_deref().unwrap_or("explicit override");
            let _ = writeln!(&mut out, "      OVERRIDDEN: {reason}");
        }
        if !s.refs.is_empty() {
            let _ = writeln!(&mut out, "      refs: {}", s.refs.join(", "));
        }
    }
    out
}

// ============================================================================
// Subcommand: diff <old.lock.json> <new.lock.json> [--format text|markdown|json]
// ============================================================================

fn cmd_diff(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "Usage: hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json]"
        );
        return Ok(());
    }

    let mut pos = Vec::new();
    let mut fmt = DiffFormat::Text;
    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            fmt = match val {
                "text" => DiffFormat::Text,
                "markdown" | "md" => DiffFormat::Markdown,
                "json" => DiffFormat::Json,
                other => {
                    return Err(format!(
                        "invalid diff format '{other}' (expected text, markdown, or json)"
                    )
                    .into())
                }
            };
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!(
                "Usage: hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json]"
            );
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'diff'", args[i]).into());
        } else {
            pos.push(PathBuf::from(&args[i]));
            i += 1;
        }
    }

    if pos.len() != 2 {
        return Err(
            "usage: hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json]"
                .into(),
        );
    }

    let old = read_lock_file(&pos[0])?;
    let new = read_lock_file(&pos[1])?;
    let diff = diff_locks(&old, &new);
    let rendered = diff.format(fmt)?;
    print!("{rendered}");
    if !rendered.ends_with('\n') {
        println!();
    }
    Ok(())
}

// ============================================================================
// Subcommand: export <xsec.lock.json> --format json|csv [-o <path>] [--pack ...]
// ============================================================================

fn cmd_export(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "Usage: hep-xsec export <xsec.lock.json> --format json|csv [-o <path>] [--pack <path> ...]"
        );
        return Ok(());
    }

    let mut lock_path: Option<PathBuf> = None;
    let mut format: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut pack_paths: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            format = Some(val.to_string());
            i += step;
        } else if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            out_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!(
                "Usage: hep-xsec export <xsec.lock.json> --format json|csv [-o <path>] [--pack <path> ...]"
            );
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'export'", args[i]).into());
        } else if lock_path.is_none() {
            lock_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let lock_path = lock_path.ok_or("usage: hep-xsec export <xsec.lock.json> --format json|csv")?;
    let fmt = format.ok_or("missing required --format json|csv")?;
    let lock = read_lock_file(&lock_path)?;

    let has_off_node = lock
        .payload
        .samples
        .values()
        .any(|s| !s.exact_node && s.xsec_pb.is_none());
    let reg = if has_off_node || !pack_paths.is_empty() {
        Some(build_registry(&pack_paths)?)
    } else {
        None
    };

    let content = match fmt.as_str() {
        "json" => match &reg {
            Some(r) => export_json_resolved(&lock, r)?,
            None => export_json(&lock)?,
        },
        "csv" => match &reg {
            Some(r) => export_csv_resolved(&lock, r)?,
            None => export_csv(&lock)?,
        },
        other => {
            return Err(format!("invalid export format '{other}' (expected json or csv)").into())
        }
    };

    if let Some(path) = out_path {
        write_output_file(&path, &content)?;
    } else {
        print!("{content}");
        if !content.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}

// ============================================================================
// Subcommand: table <xsec.lock.json> --format latex|markdown [options...]
// ============================================================================

fn cmd_table(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "Usage: hep-xsec table <xsec.lock.json> --format latex|markdown [--group-by era|process|none] [--units pb|fb|auto] [--siunitx] [--longtable] [--caption <text>] [--bib <refs.bib>] [-o <path>] [--pack <path> ...]"
        );
        return Ok(());
    }

    let mut lock_path: Option<PathBuf> = None;
    let mut opts = LatexOptions::default();
    let mut bib_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut pack_paths: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            opts.format = match val {
                "latex" | "tex" => LatexTableFormat::Latex,
                "markdown" | "md" => LatexTableFormat::Markdown,
                other => {
                    return Err(format!(
                        "invalid table format '{other}' (expected latex or markdown)"
                    )
                    .into())
                }
            };
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--group-by")? {
            opts.group_by = match val {
                "era" => LatexGroupBy::Era,
                "process" => LatexGroupBy::Process,
                "none" => LatexGroupBy::None,
                other => {
                    return Err(format!(
                        "invalid --group-by '{other}' (expected era, process, or none)"
                    )
                    .into())
                }
            };
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--units")? {
            opts.units = match val {
                "pb" => LatexUnits::Pb,
                "fb" => LatexUnits::Fb,
                "auto" => LatexUnits::Auto,
                other => {
                    return Err(
                        format!("invalid --units '{other}' (expected pb, fb, or auto)").into(),
                    )
                }
            };
            i += step;
        } else if args[i] == "--siunitx" {
            opts.siunitx = true;
            i += 1;
        } else if args[i] == "--longtable" {
            opts.longtable = true;
            i += 1;
        } else if let Some((val, step)) = take_flag_value(args, i, "--caption")? {
            opts.caption = Some(val.to_string());
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--bib")? {
            bib_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            out_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!(
                "Usage: hep-xsec table <xsec.lock.json> --format latex|markdown [--group-by era|process|none] [--units pb|fb|auto] [--siunitx] [--longtable] [--caption <text>] [--bib <refs.bib>] [-o <path>] [--pack <path> ...]"
            );
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'table'", args[i]).into());
        } else if lock_path.is_none() {
            lock_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let lock_path = lock_path.ok_or("usage: hep-xsec table <xsec.lock.json> [options...]")?;
    let lock = read_lock_file(&lock_path)?;

    let has_off_node = lock
        .payload
        .samples
        .values()
        .any(|s| !s.exact_node && s.xsec_pb.is_none());
    let rendered = if has_off_node || !pack_paths.is_empty() {
        let reg = build_registry(&pack_paths)?;
        export_table_resolved(&lock, Some(&reg), &opts)?
    } else {
        export_table(&lock, &opts)?
    };

    if let Some(path) = out_path {
        write_output_file(&path, &rendered)?;
    } else {
        print!("{rendered}");
    }

    if let Some(bib_out) = bib_path {
        let bib = export_bibtex(&lock);
        write_output_file(&bib_out, &bib)?;
    }

    Ok(())
}

// ============================================================================
// Subcommand: import pmg|genxsec|xsdb|susy-wg
// ============================================================================

fn cmd_import(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("Usage:");
        println!("  hep-xsec import pmg <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>] [--source-key <key>]");
        println!("  hep-xsec import genxsec <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--process <slug>] [--sqrt-s <TeV>] [--matching none|mlm|fxfx|ckkw|unknown]");
        println!("  hep-xsec import xsdb <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>]");
        println!("  hep-xsec import susy-wg <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>] [--format auto|fuenfundachtzig|hepi]");
        return Ok(());
    }

    match args[0].as_str() {
        "pmg" => cmd_import_pmg(&args[1..]),
        "genxsec" => cmd_import_genxsec(&args[1..]),
        "xsdb" => cmd_import_xsdb(&args[1..]),
        "susy-wg" => cmd_import_susy_wg(&args[1..]),
        other => Err(format!(
            "unknown import source '{other}' (expected pmg, genxsec, xsdb, or susy-wg)"
        )
        .into()),
    }
}

fn cmd_import_pmg(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("Usage: hep-xsec import pmg <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>] [--source-key <key>]");
        return Ok(());
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "atlas-pmg".to_string();
    let mut edition = "imported".to_string();
    let mut sqrt_s_tev = 13.6_f64;
    let mut source_key = "ATLAS:PMGxsecDB".to_string();

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            output_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack-id")? {
            pack_id = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--edition")? {
            edition = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--sqrt-s")? {
            sqrt_s_tev = val
                .parse()
                .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?;
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--source-key")? {
            source_key = val.to_string();
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!("Usage: hep-xsec import pmg <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>] [--source-key <key>]");
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import pmg'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or("usage: hep-xsec import pmg <path> -o <pack.toml>")?;
    let _ = SqrtSGeV::from_tev(sqrt_s_tev)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    let db = PmgDatabase::parse_str(&raw)?;
    let toml_out = db.to_pack_toml(&pack_id, &edition, sqrt_s_tev, &source_key)?;
    // Verify emitted pack round-trips cleanly through strict xsec-pack/0 parser.
    Pack::from_toml_str(&toml_out, |_| None)?;

    if let Some(out) = output_path {
        write_output_file(&out, &toml_out)?;
        println!("Imported {} PMG rows into {}", db.len(), out.display());
    } else {
        print!("{toml_out}");
    }
    Ok(())
}

fn cmd_import_genxsec(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("Usage: hep-xsec import genxsec <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--process <slug>] [--sqrt-s <TeV>] [--matching none|mlm|fxfx|ckkw|unknown]");
        return Ok(());
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "cms-genxsec".to_string();
    let mut edition = "imported".to_string();
    let mut process_slug = "sample".to_string();
    let mut sqrt_s_tev = 13.6_f64;
    let mut matching = MatchingScheme::Unknown;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            output_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack-id")? {
            pack_id = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--edition")? {
            edition = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--process")? {
            process_slug = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--sqrt-s")? {
            sqrt_s_tev = val
                .parse()
                .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?;
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--matching")? {
            matching = parse_matching_scheme(val)?;
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!("Usage: hep-xsec import genxsec <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--process <slug>] [--sqrt-s <TeV>] [--matching none|mlm|fxfx|ckkw|unknown]");
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import genxsec'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or("usage: hep-xsec import genxsec <path> -o <pack.toml>")?;
    let _ = SqrtSGeV::from_tev(sqrt_s_tev)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    run_import_genxsec_stub(
        &raw,
        &pack_id,
        &edition,
        &process_slug,
        sqrt_s_tev,
        matching,
        output_path.as_deref(),
    )
}

fn cmd_import_xsdb(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("Usage: hep-xsec import xsdb <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>]");
        return Ok(());
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "cms-xsdb".to_string();
    let mut edition = "imported".to_string();
    let mut sqrt_s_tev = 13.6_f64;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            output_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack-id")? {
            pack_id = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--edition")? {
            edition = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--sqrt-s")? {
            sqrt_s_tev = val
                .parse()
                .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?;
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!("Usage: hep-xsec import xsdb <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>]");
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import xsdb'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or("usage: hep-xsec import xsdb <path> -o <pack.toml>")?;
    let _ = SqrtSGeV::from_tev(sqrt_s_tev)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    run_import_xsdb_stub(&raw, &pack_id, &edition, sqrt_s_tev, output_path.as_deref())
}

fn cmd_import_susy_wg(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("Usage: hep-xsec import susy-wg <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>] [--format auto|fuenfundachtzig|hepi]");
        return Ok(());
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "lhc-susy-wg".to_string();
    let mut edition = "imported".to_string();
    let mut sqrt_s_tev = 13.0_f64;
    let mut format = "auto".to_string();

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            output_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack-id")? {
            pack_id = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--edition")? {
            edition = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--sqrt-s")? {
            sqrt_s_tev = val
                .parse()
                .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?;
            i += step;
        } else if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            match val {
                "auto" | "fuenfundachtzig" | "hepi" => format = val.to_string(),
                other => {
                    return Err(format!(
                        "invalid --format '{other}' (expected auto, fuenfundachtzig, or hepi)"
                    )
                    .into())
                }
            }
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!("Usage: hep-xsec import susy-wg <path> -o <pack.toml> [--pack-id <id>] [--edition <ed>] [--sqrt-s <TeV>] [--format auto|fuenfundachtzig|hepi]");
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import susy-wg'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or("usage: hep-xsec import susy-wg <path> -o <pack.toml>")?;
    let _ = SqrtSGeV::from_tev(sqrt_s_tev)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    run_import_susy_wg_stub(
        &raw,
        &pack_id,
        &edition,
        sqrt_s_tev,
        &format,
        output_path.as_deref(),
    )
}

// ============================================================================
// Subcommands: check & audit (Wave-1 merge stubs cleanly wired for import::table)
// ============================================================================

fn cmd_check(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("Usage: hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]");
        return Ok(());
    }

    let mut table_path: Option<PathBuf> = None;
    let mut format = "auto".to_string();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            match val {
                "auto" | "csv" | "json" => format = val.to_string(),
                other => {
                    return Err(
                        format!("invalid --format '{other}' (expected auto, csv, or json)").into(),
                    )
                }
            }
            i += step;
        } else if args[i] == "--json" {
            as_json = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!("Usage: hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]");
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'check'", args[i]).into());
        } else if table_path.is_none() {
            table_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let table_path = table_path.ok_or("usage: hep-xsec check <table.csv|json>")?;
    let raw = fs::read_to_string(&table_path)
        .map_err(|e| format!("failed to read '{}': {e}", table_path.display()))?;
    run_check_table_stub(&raw, &format, as_json)
}

fn cmd_audit(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "Usage: hep-xsec audit <table.csv|json> --against <xsec.lock.json> [--format auto|csv|json] [--rel-tol <f64>] [--json]"
        );
        return Ok(());
    }

    let mut table_path: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut format = "auto".to_string();
    let mut rel_tol = 1e-4_f64;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value(args, i, "--against")? {
            lock_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            match val {
                "auto" | "csv" | "json" => format = val.to_string(),
                other => {
                    return Err(
                        format!("invalid --format '{other}' (expected auto, csv, or json)").into(),
                    )
                }
            }
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--rel-tol")? {
            rel_tol = val
                .parse()
                .map_err(|_| format!("invalid --rel-tol value '{val}'"))?;
            i += step;
        } else if args[i] == "--json" {
            as_json = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            println!(
                "Usage: hep-xsec audit <table.csv|json> --against <xsec.lock.json> [--format auto|csv|json] [--rel-tol <f64>] [--json]"
            );
            return Ok(());
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'audit'", args[i]).into());
        } else if table_path.is_none() {
            table_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let table_path =
        table_path.ok_or("usage: hep-xsec audit <table.csv|json> --against <xsec.lock.json>")?;
    let lock_path = lock_path.ok_or("missing required --against <xsec.lock.json>")?;
    let raw = fs::read_to_string(&table_path)
        .map_err(|e| format!("failed to read '{}': {e}", table_path.display()))?;
    let lock = read_lock_file(&lock_path)?;
    run_audit_table_stub(&raw, &format, &lock, rel_tol, as_json)
}

// ----------------------------------------------------------------------------
// Importer & table-checker dispatch helpers
// ----------------------------------------------------------------------------

fn run_import_genxsec_stub(
    raw: &str,
    pack_id: &str,
    edition: &str,
    process_slug: &str,
    sqrt_s_tev: f64,
    matching: MatchingScheme,
    output_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = GenXSecReport::parse_str(raw)?;
    let toml_out = report.to_pack_toml(pack_id, edition, process_slug, sqrt_s_tev, matching)?;
    Pack::from_toml_str(&toml_out, |_| None)?;
    if let Some(out) = output_path {
        write_output_file(out, &toml_out)?;
        println!(
            "Imported GenXSecAnalyzer report into {} (process '{}:{}')",
            out.display(),
            pack_id,
            process_slug
        );
    } else {
        print!("{toml_out}");
    }
    Ok(())
}

fn run_import_xsdb_stub(
    raw: &str,
    pack_id: &str,
    edition: &str,
    sqrt_s_tev: f64,
    output_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = parse_xsdb_json(raw)?;
    if !report.quarantined.is_empty() {
        eprintln!(
            "warning: quarantined {} invalid/zero-xsec XSDB record(s)",
            report.quarantined.len()
        );
        for issue in &report.quarantined {
            eprintln!("  - {}: {}", issue.process_name, issue.message);
        }
    }
    if !report.warnings.is_empty() {
        eprintln!("note: {} XSDB sanitizer warning(s)", report.warnings.len());
    }
    let toml_out = report.to_pack_toml(pack_id, edition, sqrt_s_tev)?;
    Pack::from_toml_str(&toml_out, |_| None)?;
    if let Some(out) = output_path {
        write_output_file(out, &toml_out)?;
        println!(
            "Imported {} valid XSDB record(s) into {} ({} quarantined)",
            report.records.len(),
            out.display(),
            report.quarantined.len()
        );
    } else {
        print!("{toml_out}");
    }
    Ok(())
}

fn run_import_susy_wg_stub(
    raw: &str,
    pack_id: &str,
    edition: &str,
    sqrt_s_tev: f64,
    format: &str,
    output_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let fmt = match format {
        "auto" => SusyWgFormat::Auto,
        "fuenfundachtzig" => SusyWgFormat::Fuenfundachtzig,
        "hepi" => SusyWgFormat::Hepi,
        other => {
            return Err(format!(
                "invalid --format '{other}' (expected auto, fuenfundachtzig, or hepi)"
            )
            .into())
        }
    };
    let imported = import_susy_wg_json(raw, pack_id, edition, sqrt_s_tev, fmt)?;
    Pack::from_toml_str(&imported.pack_toml, |k| {
        imported.tables.get(k).map(String::as_str)
    })?;

    if let Some(out) = output_path {
        let base_dir = out.parent().unwrap_or_else(|| Path::new("."));
        for (rel_path, csv_content) in &imported.tables {
            validate_relative_subpath(rel_path, out, "CSV table")?;
            write_output_file(&base_dir.join(rel_path), csv_content)?;
        }
        write_output_file(out, &imported.pack_toml)?;
        println!(
            "Imported {} SUSY-WG process(es) (+ {} CSV table(s)) into {}",
            imported.process_count,
            imported.tables.len(),
            out.display()
        );
    } else {
        if !imported.tables.is_empty() {
            eprintln!(
                "warning: {} companion CSV table(s) were generated; pass -o <pack.toml> to write them to disk",
                imported.tables.len()
            );
        }
        print!("{}", imported.pack_toml);
    }
    Ok(())
}

fn parse_table_format(raw: &str) -> Result<TableFormat, Box<dyn std::error::Error>> {
    match raw {
        "auto" => Ok(TableFormat::Auto),
        "csv" => Ok(TableFormat::Csv),
        "json" => Ok(TableFormat::Json),
        other => Err(format!("invalid --format '{other}' (expected auto, csv, or json)").into()),
    }
}

fn run_check_table_stub(
    raw: &str,
    format: &str,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let fmt = parse_table_format(format)?;
    let report = check_table_str(raw, fmt)?;
    if as_json {
        println!("{}", report.to_json_pretty()?);
    } else {
        print!("{}", report.to_text());
    }
    if report.has_errors() {
        return Err("table check found error-level issue(s)".into());
    }
    Ok(())
}

fn run_audit_table_stub(
    raw: &str,
    format: &str,
    lock: &LockFile,
    rel_tol: f64,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let fmt = parse_table_format(format)?;
    let report = audit_table_against_lock(raw, fmt, lock, rel_tol)?;
    if as_json {
        println!("{}", report.to_json_pretty()?);
    } else {
        print!("{}", report.to_text());
    }
    if report.has_mismatches() {
        return Err(
            "table audit detected drift or missing/invalid entries against lockfile".into(),
        );
    }
    Ok(())
}

// ============================================================================
// Filesystem & Argument Helpers (CLI-only — never in library crate!)
// ============================================================================

fn build_registry(extra_packs: &[PathBuf]) -> Result<PackRegistry, Box<dyn std::error::Error>> {
    #[cfg(feature = "bundled-packs")]
    let mut reg = hep_xsec::bundled_registry()?;
    #[cfg(not(feature = "bundled-packs"))]
    let mut reg = PackRegistry::new();

    for path in extra_packs {
        let pack = load_pack_from_path(path)?;
        reg.mount(pack)?;
    }
    reg.check_alias_uniqueness()?;
    Ok(reg)
}

fn load_pack_from_path(path: &Path) -> Result<Pack, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read pack '{}': {e}", path.display()))?;
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));

    let json_val: serde_json::Value = if is_json {
        serde_json::from_str(&raw)?
    } else {
        let tv: toml::Value = toml::from_str(&raw)?;
        serde_json::to_value(tv)?
    };

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rel_tables: BTreeSet<String> = BTreeSet::new();
    collect_table_refs(&json_val, &mut rel_tables);

    let mut loaded_tables: BTreeMap<String, String> = BTreeMap::new();
    for rel in rel_tables {
        validate_relative_subpath(&rel, path, "table")?;
        let full = parent.join(&rel);
        let csv_text = fs::read_to_string(&full).map_err(|e| {
            format!(
                "failed to read CSV table '{}' referenced by '{}': {e}",
                full.display(),
                path.display()
            )
        })?;
        loaded_tables.insert(rel, csv_text);
    }

    let resolver = |name: &str| loaded_tables.get(name).map(String::as_str);
    let pack = if is_json {
        Pack::from_json_str(&raw, resolver)?
    } else {
        Pack::from_toml_str(&raw, resolver)?
    };
    Ok(pack)
}

fn validate_relative_subpath(
    rel: &str,
    owner: &Path,
    kind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let p = Path::new(rel);
    if rel.trim().is_empty()
        || p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(format!(
            "'{}' references disallowed {kind} path '{rel}' (must be a clean relative path without '..')",
            owner.display()
        )
        .into());
    }
    Ok(())
}

fn collect_table_refs(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    let Some(root) = val.as_object() else {
        return;
    };
    // Only inspect top-level `process[*].table` and `br[*].table`, ignoring `x-*` extension maps.
    for section in ["process", "br"] {
        if let Some(serde_json::Value::Array(items)) = root.get(section) {
            for item in items {
                if let Some(serde_json::Value::String(s)) =
                    item.as_object().and_then(|m| m.get("table"))
                {
                    out.insert(s.clone());
                }
            }
        }
    }
}

fn read_lock_file(path: &Path) -> Result<LockFile, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read lockfile '{}': {e}", path.display()))?;
    Ok(LockFile::from_json_str(&text)?)
}

fn write_output_file(path: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, content)
        .map_err(|e| format!("failed to write '{}': {e}", path.display()).into())
}

fn take_flag_value<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
) -> Result<Option<(&'a str, usize)>, Box<dyn std::error::Error>> {
    take_flag_value_any(args, idx, &[flag])
}

fn take_flag_value_any<'a>(
    args: &'a [String],
    idx: usize,
    flags: &[&str],
) -> Result<Option<(&'a str, usize)>, Box<dyn std::error::Error>> {
    let cur = args[idx].as_str();
    for &flag in flags {
        if cur == flag {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| format!("{flag} requires a value"))?;
            return Ok(Some((val.as_str(), 2)));
        }
        if let Some(rest) = cur.strip_prefix(flag) {
            if let Some(val) = rest.strip_prefix('=') {
                return Ok(Some((val, 1)));
            }
        }
    }
    Ok(None)
}

fn parse_matching_scheme(raw: &str) -> Result<MatchingScheme, Box<dyn std::error::Error>> {
    match raw.to_ascii_lowercase().as_str() {
        "none" => Ok(MatchingScheme::None),
        "mlm" => Ok(MatchingScheme::Mlm),
        "fxfx" => Ok(MatchingScheme::Fxfx),
        "ckkw" => Ok(MatchingScheme::Ckkw),
        "unknown" => Ok(MatchingScheme::Unknown),
        other => Err(format!(
            "invalid --matching '{other}' (expected none, mlm, fxfx, ckkw, or unknown)"
        )
        .into()),
    }
}

fn print_usage() {
    println!("hep-xsec {VERSION} — Offline-first particle physics cross-section toolkit");
    println!();
    println!("Usage:");
    println!("  hep-xsec packs [list | show <id[@edition]>] [--pack <path> ...] [--json]");
    println!(
        "  hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--json]"
    );
    println!("  hep-xsec lock [xsec.toml] [-o xsec.lock.json|-] [--pack <path> ...] [--strict] [--explain] [--lint-json] [--canonical]");
    println!("  hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json]");
    println!(
        "  hep-xsec export <xsec.lock.json> --format json|csv [-o <path>] [--pack <path> ...]"
    );
    println!("  hep-xsec table <xsec.lock.json> --format latex|markdown [--group-by era|process|none] [--units pb|fb|auto] [--siunitx] [--longtable] [--caption <text>] [--bib <refs.bib>] [-o <path>]");
    println!("  hep-xsec import <pmg|genxsec|xsdb|susy-wg> <path> -o <pack.toml> [options...]");
    println!("  hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]");
    println!("  hep-xsec audit <table.csv|json> --against <xsec.lock.json> [--format auto|csv|json] [--rel-tol <f64>] [--json]");
    println!();
    println!("Options:");
    println!("  -h, --help      Print help information");
    println!("  -V, --version   Print version information");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn flag_parser_handles_separate_and_equals_forms() {
        let args = svec(&["--sqrt-s=13.6", "--param", "m_h=125.09", "-o", "out.json"]);
        assert_eq!(
            take_flag_value(&args, 0, "--sqrt-s").unwrap(),
            Some(("13.6", 1))
        );
        assert_eq!(
            take_flag_value(&args, 1, "--param").unwrap(),
            Some(("m_h=125.09", 2))
        );
        assert_eq!(
            take_flag_value_any(&args, 3, &["-o", "--output"]).unwrap(),
            Some(("out.json", 2))
        );
    }

    #[test]
    fn pmg_to_pack_toml_roundtrips_through_strict_pack_parser() {
        let fixture = r#"
dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag
410470 PhPy8EG_ttbar_nonallhad 729.77 0.54382 1.139756 0.048 -0.056 PowhegPythia8EvtGen e6337
410470 PhPy8EG_ttbar_nonallhad 831.76 0.54382 1.000000 0.048 -0.056 PowhegPythia8EvtGen e8514
9000123 Signed_Interference_Test -0.125 1.0 1.0 0.0 0.0 Sherpa e9001
"#;
        let db = PmgDatabase::parse_str(fixture).unwrap();
        let toml_text = db
            .to_pack_toml("atlas-pmg-test", "mc23", 13.6, "ATLAS:PMGxsecDB")
            .unwrap();
        let pack = Pack::from_toml_str(&toml_text, |_| None).unwrap();
        assert_eq!(pack.id, "atlas-pmg-test");
        assert_eq!(pack.processes.len(), 3);
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn cli_end_to_end_lock_diff_export_table_and_packs() {
        let base = env::temp_dir().join(format!("hep_xsec_cli_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let manifest1 = base.join("xsec_v1.toml");
        let manifest2 = base.join("xsec_v2.toml");
        let lock1 = base.join("v1.lock.json");
        let lock2 = base.join("v2.lock.json");
        let exp_json = base.join("export.json");
        let exp_csv = base.join("export.csv");
        let tab_tex = base.join("table.tex");
        let tab_bib = base.join("refs.bib");

        fs::write(
            &manifest1,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L2Nu"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();

        fs::write(
            &manifest2,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L2Nu"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "WpH_125"
campaign = "Summer22EE"
process = "lhc-higgs-wg:wph"
params = { m_h = 125.0 }
generator = { xsec_pb = 0.89, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();

        // packs list & show + lookup
        run(&svec(&["packs"])).unwrap();
        run(&svec(&["packs", "list"])).unwrap();
        run(&svec(&["packs", "show", "lhc-top@2022.07"])).unwrap();
        run(&svec(&["lookup", "lhc-top:ttbar", "--sqrt-s", "13.6"])).unwrap();

        // lock v1 and v2
        run(&svec(&[
            "lock",
            manifest1.to_str().unwrap(),
            "-o",
            lock1.to_str().unwrap(),
            "--explain",
        ]))
        .unwrap();
        run(&svec(&[
            "lock",
            manifest2.to_str().unwrap(),
            "-o",
            lock2.to_str().unwrap(),
            "--lint-json",
        ]))
        .unwrap();

        // diff v1 -> v2 in all 3 formats
        for fmt in ["text", "markdown", "json"] {
            run(&svec(&[
                "diff",
                lock1.to_str().unwrap(),
                lock2.to_str().unwrap(),
                "--format",
                fmt,
            ]))
            .unwrap();
        }

        // export json & csv
        run(&svec(&[
            "export",
            lock2.to_str().unwrap(),
            "--format",
            "json",
            "-o",
            exp_json.to_str().unwrap(),
        ]))
        .unwrap();
        run(&svec(&[
            "export",
            lock2.to_str().unwrap(),
            "--format",
            "csv",
            "-o",
            exp_csv.to_str().unwrap(),
        ]))
        .unwrap();
        assert!(fs::read_to_string(&exp_json)
            .unwrap()
            .contains("\"xsec-export/0\""));
        assert!(fs::read_to_string(&exp_csv)
            .unwrap()
            .starts_with("name,dataset,sqrt_s_tev,xsec_pb"));

        // table + bib
        run(&svec(&[
            "table",
            lock2.to_str().unwrap(),
            "--format",
            "latex",
            "--group-by",
            "era",
            "--units",
            "auto",
            "--siunitx",
            "--longtable",
            "--bib",
            tab_bib.to_str().unwrap(),
            "-o",
            tab_tex.to_str().unwrap(),
        ]))
        .unwrap();
        let tex_out = fs::read_to_string(&tab_tex).unwrap();
        let bib_out = fs::read_to_string(&tab_bib).unwrap();
        assert!(tex_out.contains("\\begin{longtable}"));
        assert!(bib_out.contains("@article{Czakon:2013goa,"));
        assert!(bib_out.contains("@techreport{LHCHWG:2024interim,"));

        // Custom --pack with sibling CSV table
        let pack_dir = base.join("custom_pack");
        fs::create_dir_all(&pack_dir).unwrap();
        fs::write(pack_dir.join("grid.csv"), "m_x,xsec\n100,10.0\n200,2.5\n").unwrap();
        let custom_pack_toml = pack_dir.join("pack.toml");
        fs::write(
            &custom_pack_toml,
            r#"
schema = "xsec-pack/0"
id = "custom-cli"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "Custom:2026"

[[process]]
id = "scalar_x"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "Custom:2026"
unit = "pb"
axes = [{ name = "m_x", unit = "GeV", scale = "log" }]
interp = "linear"
table = "grid.csv"
"#,
        )
        .unwrap();
        run(&svec(&[
            "lookup",
            "custom-cli:scalar_x",
            "--sqrt-s",
            "13.6",
            "--param",
            "m_x=100",
            "--pack",
            custom_pack_toml.to_str().unwrap(),
        ]))
        .unwrap();

        // Denied lint must exit with error and NOT write lockfile.
        let bad_manifest = base.join("bad.toml");
        let bad_lock = base.join("bad.lock.json");
        fs::write(
            &bad_manifest,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "BadLHE"
generator = { xsec_pb = 50000.0, source = "lhe", matching = "mlm", lhe_level = true }
"#,
        )
        .unwrap();
        assert!(run(&svec(&[
            "lock",
            bad_manifest.to_str().unwrap(),
            "-o",
            bad_lock.to_str().unwrap(),
        ]))
        .is_err());
        assert!(!bad_lock.exists());

        // End-to-end `import pmg` CLI command.
        let pmg_in = base.join("PMGxsecDB_mc23.txt");
        let pmg_out = base.join("pmg_pack.toml");
        fs::write(
            &pmg_in,
            "dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag\n\
             410470 PhPy8EG_ttbar 729.77 0.54382 1.139756 0.048 -0.056 PowhegPythia8EvtGen e6337\n",
        )
        .unwrap();
        run(&svec(&[
            "import",
            "pmg",
            pmg_in.to_str().unwrap(),
            "-o",
            pmg_out.to_str().unwrap(),
            "--pack-id",
            "atlas-pmg-cli",
            "--edition",
            "mc23",
            "--sqrt-s",
            "13.6",
        ]))
        .unwrap();
        assert!(pmg_out.exists());
        run(&svec(&[
            "lookup",
            "atlas-pmg-cli:dsid_410470_e6337",
            "--sqrt-s",
            "13.6",
            "--pack",
            pmg_out.to_str().unwrap(),
        ]))
        .unwrap();

        // [R-M5] packs --json, lookup --json, lock -o - --canonical
        run(&svec(&["packs", "--json"])).unwrap();
        run(&svec(&["packs", "show", "lhc-top@2022.07", "--json"])).unwrap();
        run(&svec(&[
            "lookup",
            "lhc-top:ttbar",
            "--sqrt-s",
            "13.6",
            "--json",
        ]))
        .unwrap();
        run(&svec(&[
            "lock",
            manifest1.to_str().unwrap(),
            "-o",
            "-",
            "--canonical",
        ]))
        .unwrap();

        // [R-m3] --help accepted after positional args on import/check/audit
        run(&svec(&["check", "foo.csv", "--help"])).unwrap();
        run(&svec(&["audit", "foo.csv", "--help"])).unwrap();
        run(&svec(&["import", "pmg", "foo.txt", "--help"])).unwrap();
        run(&svec(&["import", "genxsec", "foo.log", "--help"])).unwrap();
        run(&svec(&["import", "xsdb", "foo.json", "--help"])).unwrap();
        run(&svec(&["import", "susy-wg", "foo.json", "--help"])).unwrap();

        // [R-M3] Pack with x-provenance = { table = "..." } must NOT try to open CSV,
        // while table = "../secret.txt" or absolute path MUST be rejected!
        let x_ext_pack = pack_dir.join("x_ext_pack.toml");
        fs::write(
            &x_ext_pack,
            r#"
schema = "xsec-pack/0"
id = "x-ext-test"
edition = "2026.01"
license = "CC0-1.0"
x-provenance = { table = "Table 1 of arXiv:2402.09955" }

[[source]]
key = "Custom:2026"

[[process]]
id = "p1"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "Custom:2026"
unit = "pb"
value = 4.2
x-provenance = { table = "Table 2" }
"#,
        )
        .unwrap();
        let loaded_ext = load_pack_from_path(&x_ext_pack).unwrap();
        assert_eq!(loaded_ext.id, "x-ext-test");

        let bad_traversal_pack = pack_dir.join("traversal_pack.toml");
        fs::write(
            &bad_traversal_pack,
            r#"
schema = "xsec-pack/0"
id = "trav-test"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "Custom:2026"

[[process]]
id = "p1"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "Custom:2026"
unit = "pb"
axes = [{ name = "m_x", scale = "log" }]
table = "../secret.csv"
"#,
        )
        .unwrap();
        assert!(load_pack_from_path(&bad_traversal_pack).is_err());

        // [R-M1] Missing manifest.overlays and parent-dir traversal overlays must fail loudly.
        let missing_ov_manifest = base.join("missing_overlay.toml");
        fs::write(
            &missing_ov_manifest,
            r#"
schema = "xsec-analysis/0"
overlays = ["does_not_exist.toml"]
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
generator = { xsec_pb = 1.0, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        assert!(run(&svec(&[
            "lock",
            missing_ov_manifest.to_str().unwrap(),
            "-o",
            base.join("missing_ov.lock.json").to_str().unwrap(),
        ]))
        .is_err());

        let trav_ov_manifest = base.join("trav_overlay.toml");
        fs::write(
            &trav_ov_manifest,
            r#"
schema = "xsec-analysis/0"
overlays = ["../escape.toml"]
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
generator = { xsec_pb = 1.0, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        assert!(run(&svec(&[
            "lock",
            trav_ov_manifest.to_str().unwrap(),
            "-o",
            base.join("trav_ov.lock.json").to_str().unwrap(),
        ]))
        .is_err());

        // Valid overlay loads and resolves cleanly!
        let valid_ov_manifest = base.join("valid_overlay.toml");
        fs::write(
            &valid_ov_manifest,
            r#"
schema = "xsec-analysis/0"
overlays = ["custom_pack/x_ext_pack.toml"]
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S_ov"
process = "x-ext-test:p1"
generator = { xsec_pb = 4.2, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        run(&svec(&[
            "lock",
            valid_ov_manifest.to_str().unwrap(),
            "-o",
            base.join("valid_ov.lock.json").to_str().unwrap(),
        ]))
        .unwrap();

        let _ = fs::remove_dir_all(&base);
    }
}
