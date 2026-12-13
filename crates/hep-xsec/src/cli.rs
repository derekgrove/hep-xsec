//! Unified command-line interface shared by the `hep-xsec` Rust binary and Python `hep_xsec._cli`.
//!
//! Gated behind `#[cfg(feature = "cli")]` so `--no-default-features` and `wasm32-unknown-unknown`
//! library builds remain pure with zero `std::fs`, `std::env`, or `std::process` usage.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Arguments;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use crate::diff::{diff_locks_with_options, DiffFormat};
use crate::export::{
    build_combine_from_ledger, build_combine_from_lock, export_bibtex, export_combine_datacard,
    export_combine_json, export_correctionlib_ledger, export_correctionlib_lock,
    export_correctionlib_reweight, export_csv, export_csv_resolved, export_fig_lock,
    export_fig_process_curve, export_json, export_json_resolved, export_ledger_csv,
    export_ledger_json, export_table_resolved, CombineOptions, FigOptions, LatexGroupBy,
    LatexOptions, LatexRounding, LatexTableFormat, LatexUnits, NuisancePreset,
};
use crate::import::{
    audit_table_against_lock_full, check_table_str, import_susy_wg_json_with_meta, parse_xsdb_json,
    GenXSecReport, ImportMeta, PmgDatabase, SusyWgFormat, TableFormat,
};
use crate::provenance::SourceKind;
use crate::{
    build_ledger, build_lock, plan_ledger_reweight_with_options, plan_reweight_with_options,
    AnalysisManifest, ExplainReport, LedgerManifest, LedgerOptions, LintLevel, LockFile,
    LockOptions, MatchMode, MatchingScheme, NormLedger, Pack, PackRegistry, ReweightOptions,
    ReweightPlan, SqrtSGeV, SupersessionScope, TotalRule, XsecError, XsecUnit,
};

/// Crate semantic version compiled into this CLI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Optional build commit SHA injected via `HEP_XSEC_GIT_SHA` at compile time (no `build.rs`).
pub const GIT_SHA: &str = match option_env!("HEP_XSEC_GIT_SHA") {
    Some(sha) if !sha.is_empty() => sha,
    _ => "unknown",
};

const DEFAULT_IMPORT_LICENSE: &str = "LicenseRef-Unspecified";

/// Internal CLI failure classification distinguishing broken stdout pipes, silent exit codes,
/// and human-facing errors.
#[derive(Debug)]
enum CliError {
    BrokenPipe,
    Exit(i32),
    Message(String),
}

type CliResult<T = ()> = std::result::Result<T, CliError>;

impl From<String> for CliError {
    fn from(msg: String) -> Self {
        Self::Message(msg)
    }
}

impl From<&str> for CliError {
    fn from(msg: &str) -> Self {
        Self::Message(msg.to_string())
    }
}

impl From<XsecError> for CliError {
    fn from(err: XsecError) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<serde_json::Error> for CliError {
    fn from(err: serde_json::Error) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<toml::de::Error> for CliError {
    fn from(err: toml::de::Error) -> Self {
        Self::Message(err.to_string())
    }
}

struct CliIo<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl CliIo<'_> {
    fn out_str(&mut self, s: &str) -> CliResult {
        self.out.write_all(s.as_bytes()).map_err(map_stdout_err)
    }

    fn out_line(&mut self, s: &str) -> CliResult {
        self.out_str(s)?;
        self.out_str("\n")
    }

    fn out_fmt(&mut self, args: Arguments<'_>) -> CliResult {
        self.out.write_fmt(args).map_err(map_stdout_err)
    }

    fn out_fmtln(&mut self, args: Arguments<'_>) -> CliResult {
        self.out_fmt(args)?;
        self.out_str("\n")
    }

    fn err_str(&mut self, s: &str) {
        let _ = self.err.write_all(s.as_bytes());
    }

    fn err_fmtln(&mut self, args: Arguments<'_>) {
        let _ = self.err.write_fmt(args);
        let _ = self.err.write_all(b"\n");
    }

    fn flush_out(&mut self) -> CliResult {
        self.out.flush().map_err(map_stdout_err)
    }

    fn flush_err(&mut self) {
        let _ = self.err.flush();
    }
}

fn map_stdout_err(err: io::Error) -> CliError {
    if err.kind() == io::ErrorKind::BrokenPipe {
        CliError::BrokenPipe
    } else {
        CliError::Message(format!("failed writing to stdout: {err}"))
    }
}

/// Entrypoint for the native binary returning [`ExitCode`] using [`std::env::args_os`].
pub fn main_os() -> ExitCode {
    let code = run_cli_os(std::env::args_os());
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// Run the CLI from an OS argv iterator (including `argv[0]`, like [`std::env::args_os`]).
///
/// Never panics on non-UTF-8 arguments: prints a clean diagnostic to stderr and returns exit code `2`.
pub fn run_cli_os<I: IntoIterator<Item = OsString>>(args: I) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_cli_os_with_io(args, &mut stdout, &mut stderr)
}

fn run_cli_os_with_io<I: IntoIterator<Item = OsString>>(
    args: I,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let mut parsed = Vec::new();
    for raw in args.into_iter().skip(1) {
        match raw.into_string() {
            Ok(s) => parsed.push(s),
            Err(bad) => {
                let _ = writeln!(err, "error: non-UTF-8 command-line argument: {bad:?}");
                let _ = err.flush();
                return 2;
            }
        }
    }
    run_cli_args_with_io(&parsed, out, err)
}

/// Run the CLI from UTF-8 subcommand arguments (without `argv[0]`, like Python `sys.argv[1:]`).
///
/// Handles `BrokenPipe` (`EPIPE`) on stdout gracefully by exiting `0` without panicking.
pub fn run_cli_args(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_cli_args_with_io(args, &mut stdout, &mut stderr)
}

fn run_cli_args_with_io(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut io = CliIo { out, err };
    let res = dispatch(args, &mut io);
    match res {
        Ok(()) => match io.flush_out() {
            Ok(()) | Err(CliError::BrokenPipe) => {
                io.flush_err();
                0
            }
            Err(CliError::Exit(code)) => {
                io.flush_err();
                code
            }
            Err(CliError::Message(msg)) => {
                io.err_fmtln(format_args!("error: {msg}"));
                io.flush_err();
                1
            }
        },
        Err(CliError::BrokenPipe) => 0,
        Err(CliError::Exit(code)) => {
            let _ = io.flush_out();
            io.flush_err();
            code
        }
        Err(CliError::Message(msg)) => {
            let _ = io.flush_out();
            io.err_fmtln(format_args!("error: {msg}"));
            io.flush_err();
            1
        }
    }
}

fn dispatch(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return print_usage(io);
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        return io.out_fmtln(format_args!("hep-xsec {VERSION}"));
    }

    match args[0].as_str() {
        "packs" => cmd_packs(&args[1..], io),
        "lookup" => cmd_lookup(&args[1..], io),
        "explain" => cmd_explain(&args[1..], io),
        "about" => cmd_about(&args[1..], io),
        "lock" => cmd_lock(&args[1..], io),
        "ledger" => cmd_ledger(&args[1..], io),
        "reweight" => cmd_reweight(&args[1..], io),
        "diff" => cmd_diff(&args[1..], io),
        "export" => cmd_export(&args[1..], io),
        "table" => cmd_table(&args[1..], io),
        "import" => cmd_import(&args[1..], io),
        "check" => cmd_check(&args[1..], io),
        "audit" => cmd_audit(&args[1..], io),
        other => Err(CliError::from(XsecError::InvalidAnalysis(format!(
            "unknown subcommand '{other}' (run 'hep-xsec --help' for usage)"
        )))),
    }
}

// ============================================================================
// Significant-figure formatting (Fix 23)
// ============================================================================

/// Format a cross-section or physical scalar using `sig_figs` significant figures,
/// switching to scientific notation when `0 < |val| < 1e-3` or `|val| >= 1e6`.
///
/// Guarantees small positive values (e.g. `1e-9 pb`) never collapse to `0.000000 pb`.
pub fn format_sig_figs(val: f64, sig_figs: usize) -> String {
    if !val.is_finite() {
        return format!("{val}");
    }
    if val == 0.0 {
        return "0".to_string();
    }
    let sig = sig_figs.max(1);
    let sign = if val < 0.0 { "-" } else { "" };
    let abs = val.abs();

    let sci = format!("{abs:.prec$e}", prec = sig - 1);
    let Some((mantissa, exp_str)) = sci.split_once('e') else {
        return format!("{val}");
    };
    let Ok(exp) = exp_str.parse::<i32>() else {
        return format!("{val}");
    };

    if !(-3..6).contains(&exp) {
        let trimmed = trim_decimal_zeros(mantissa);
        return format!("{sign}{trimmed}e{exp}");
    }

    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    if exp < 0 {
        let zeros = (-exp - 1) as usize;
        let raw = format!("0.{}{digits}", "0".repeat(zeros));
        format!("{sign}{}", trim_decimal_zeros(&raw))
    } else {
        let int_digits = (exp as usize) + 1;
        if int_digits >= digits.len() {
            let pad = int_digits - digits.len();
            format!("{sign}{digits}{}", "0".repeat(pad))
        } else {
            let raw = format!("{}.{}", &digits[..int_digits], &digits[int_digits..]);
            format!("{sign}{}", trim_decimal_zeros(&raw))
        }
    }
}

fn trim_decimal_zeros(s: &str) -> &str {
    if !s.contains('.') {
        return s;
    }
    let trimmed = s.trim_end_matches('0');
    trimmed.strip_suffix('.').unwrap_or(trimmed)
}

// ============================================================================
// Structured `about` metadata shared by CLI and Python `hx.about()`
// ============================================================================

/// Return the compile-time enabled Cargo features of `hep-xsec` in deterministic order.
pub fn enabled_features() -> Vec<&'static str> {
    vec![
        #[cfg(feature = "bundled-packs")]
        "bundled-packs",
        #[cfg(feature = "cli")]
        "cli",
        #[cfg(feature = "test-preserve-order")]
        "test-preserve-order",
    ]
}

/// Build the canonical JSON structure for `hep-xsec about --json` and Python `hx.about()`.
pub fn about_json_value(reg: &PackRegistry) -> serde_json::Value {
    let packs: Vec<serde_json::Value> = reg
        .mounted_packs()
        .map(|pack| {
            let sources: Vec<serde_json::Value> = pack
                .sources
                .values()
                .map(|src| {
                    serde_json::json!({
                        "key": src.key,
                        "kind": src.kind.map(source_kind_str),
                        "doi": src.doi,
                        "arxiv": src.arxiv,
                        "url": src.url,
                        "see_also": src.see_also,
                        "revision": src.revision,
                        "accessed": src.accessed,
                        "license": src.license,
                    })
                })
                .collect();
            serde_json::json!({
                "id": pack.id,
                "edition": pack.edition,
                "ref": format!("{}@{}", pack.id, pack.edition),
                "license": pack.license,
                "content_sha256": pack.content_sha256,
                "superseded_by": pack.superseded_by,
                "supersession_scope": pack
                    .superseded_by
                    .as_ref()
                    .map(|_| supersession_scope_str(&pack.supersession_scope)),
                "process_count": pack.processes.len(),
                "br_count": pack.branching_ratios.len(),
                "sources": sources,
            })
        })
        .collect();

    serde_json::json!({
        "version": VERSION,
        "git_sha": GIT_SHA,
        "code_license": env!("CARGO_PKG_LICENSE"),
        "repository": env!("CARGO_PKG_REPOSITORY"),
        "features": enabled_features(),
        "packs": packs,
        "citation": {
            "tool": format!("hep-xsec v{VERSION} ({})", env!("CARGO_PKG_REPOSITORY")),
            "note": "Always cite the underlying primary physics papers listed per pack; run `hep-xsec table <lock.json> --bib refs.bib` to export BibTeX entries.",
        },
    })
}

fn source_kind_str(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Paper => "paper",
        SourceKind::Report => "report",
        SourceKind::Twiki => "twiki",
        SourceKind::Database => "database",
        SourceKind::GeneratorLog => "generator_log",
        SourceKind::Private => "private",
    }
}

fn supersession_scope_str(scope: &SupersessionScope) -> &'static str {
    match scope {
        SupersessionScope::All => "all",
        SupersessionScope::ProcessesOnly => "processes_only",
        SupersessionScope::BranchingRatiosOnly => "branching_ratios_only",
        SupersessionScope::Scoped { .. } => "scoped",
    }
}

// ============================================================================
// Subcommand: about [--json] [--pack <path> ...]
// ============================================================================

fn cmd_about(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if args[i] == "--json" {
            as_json = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line("Usage: hep-xsec about [--json] [--pack <path.toml|json> ...]");
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'about'", args[i]).into());
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let reg = build_registry(&pack_paths)?;
    if as_json {
        let val = about_json_value(&reg);
        return io.out_line(&serde_json::to_string_pretty(&val)?);
    }

    let features = enabled_features();
    let feat_str = if features.is_empty() {
        "none".to_string()
    } else {
        features.join(", ")
    };

    io.out_fmtln(format_args!("hep-xsec {VERSION}"))?;
    io.out_fmtln(format_args!("commit:   {GIT_SHA}"))?;
    io.out_fmtln(format_args!(
        "license:  {} (code); per-pack licenses below (data)",
        env!("CARGO_PKG_LICENSE")
    ))?;
    io.out_fmtln(format_args!("features: {feat_str}"))?;

    let mounted: Vec<&Pack> = reg.mounted_packs().collect();
    io.out_line("")?;
    io.out_fmtln(format_args!("Mounted packs ({}):", mounted.len()))?;
    for pack in &mounted {
        let sup = pack
            .superseded_by
            .as_deref()
            .map(|s| {
                format!(
                    " (superseded by {s}; scope: {})",
                    supersession_scope_str(&pack.supersession_scope)
                )
            })
            .unwrap_or_default();
        io.out_fmtln(format_args!(
            "  - {}@{}  [{}]  ({} processes, {} BRs){sup}",
            pack.id,
            pack.edition,
            pack.license,
            pack.processes.len(),
            pack.branching_ratios.len()
        ))?;
        io.out_fmtln(format_args!("      sha256: {}", pack.content_sha256))?;
        if !pack.sources.is_empty() {
            let refs: Vec<String> = pack
                .sources
                .values()
                .map(|src| {
                    let mut tags = Vec::new();
                    if let Some(doi) = &src.doi {
                        tags.push(format!("doi:{doi}"));
                    }
                    if let Some(arxiv) = &src.arxiv {
                        tags.push(format!("arXiv:{arxiv}"));
                    }
                    if tags.is_empty() {
                        src.key.clone()
                    } else {
                        format!("{} ({})", src.key, tags.join(", "))
                    }
                })
                .collect();
            io.out_fmtln(format_args!("      citations: {}", refs.join("; ")))?;
        }
    }

    io.out_line("")?;
    io.out_line("Citation:")?;
    io.out_fmtln(format_args!(
        "  Tool:    hep-xsec v{VERSION} ({})",
        env!("CARGO_PKG_REPOSITORY")
    ))?;
    io.out_line("  Physics: Always cite the underlying primary papers listed per pack (run `hep-xsec table <lock.json> --bib refs.bib`).")?;
    Ok(())
}

// ============================================================================
// Subcommand: explain
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExplainFormat {
    Text,
    Latex,
    Json,
}

fn print_explain_usage(io: &mut CliIo<'_>) -> CliResult {
    io.out_line("Usage:")?;
    io.out_line("  hep-xsec explain <pack:slug|pack@edition:slug> --sqrt-s <TeV> [--param k=v ...] [--format text|latex|json] [--pack <path> ...]")?;
    io.out_line("  hep-xsec explain <pack:br_id|pack@edition:br_id> [--param k=v ...] [--format text|latex|json] [--pack <path> ...]")?;
    io.out_line(
        "  hep-xsec explain <lock.json> <sample|--sample <name>|--all> [--format text|latex|json] [--pack <path> ...] [--offline]",
    )?;
    io.out_line(
        "  hep-xsec explain <ledger.json> [--lock <lock.json>] <sample|--sample <name>|--all> [--yield | --mc-stat] [--format text|latex|json] [--pack <path> ...] [--offline]",
    )?;
    io.out_line(
        "  hep-xsec explain <reweight.json> <sample|--sample <name>|--all> [--old-lock <old.json>] [--new-lock <new.json>] [--old-pack <path> ...] [--new-pack <path> ...] [--format text|latex|json] [--pack <path> ...] [--offline]",
    )
}

fn cmd_explain(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return print_explain_usage(io);
    }

    let mut pos: Vec<String> = Vec::new();
    let mut sqrt_s_tev: Option<f64> = None;
    let mut params: BTreeMap<String, f64> = BTreeMap::new();
    let mut fmt = ExplainFormat::Text;
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut old_pack_paths: Vec<PathBuf> = Vec::new();
    let mut new_pack_paths: Vec<PathBuf> = Vec::new();
    let mut all = false;
    let mut offline = false;
    let mut sample_flag: Option<String> = None;
    let mut lock_flag: Option<PathBuf> = None;
    let mut explain_yield = false;
    let mut explain_mc_stat = false;
    let mut old_lock_flag: Option<PathBuf> = None;
    let mut new_lock_flag: Option<PathBuf> = None;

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
        } else if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            fmt = match val {
                "text" => ExplainFormat::Text,
                "latex" | "tex" => ExplainFormat::Latex,
                "json" => ExplainFormat::Json,
                other => {
                    return Err(format!(
                        "invalid explain format '{other}' (expected text, latex, or json)"
                    )
                    .into());
                }
            };
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--old-pack")? {
            old_pack_paths.push(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--new-pack")? {
            new_pack_paths.push(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--sample")? {
            sample_flag = Some(val.to_string());
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--lock")? {
            lock_flag = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--old-lock")? {
            old_lock_flag = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--new-lock")? {
            new_lock_flag = Some(PathBuf::from(val));
            i += step;
        } else if args[i] == "--yield" {
            explain_yield = true;
            i += 1;
        } else if args[i] == "--mc-stat" {
            explain_mc_stat = true;
            i += 1;
        } else if args[i] == "--all" {
            all = true;
            i += 1;
        } else if args[i] == "--offline" {
            offline = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return print_explain_usage(io);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'explain'", args[i]).into());
        } else {
            pos.push(args[i].clone());
            i += 1;
        }
    }

    if pos.is_empty() {
        return Err(
            "usage: hep-xsec explain <target> [--sqrt-s <TeV>] | <lock|ledger|reweight.json> <sample|--sample <name>|--all>"
                .into(),
        );
    }
    if pos.len() > 2 {
        return Err(format!("unexpected positional argument '{}'", pos[2]).into());
    }

    let is_file_target = pos.len() == 2
        || all
        || sample_flag.is_some()
        || lock_flag.is_some()
        || explain_yield
        || explain_mc_stat
        || old_lock_flag.is_some()
        || new_lock_flag.is_some()
        || !old_pack_paths.is_empty()
        || !new_pack_paths.is_empty()
        || Path::new(&pos[0]).is_file()
        || (!pos[0].contains(':') && pos[0].to_ascii_lowercase().ends_with(".json"));

    if !is_file_target {
        if offline {
            return Err(
                "--offline is only valid when explaining a lockfile, ledger, or reweight plan"
                    .into(),
            );
        }
        let target = &pos[0];
        let reg = build_registry(&pack_paths)?;
        let report = if let Some(e_tev) = sqrt_s_tev {
            let e = SqrtSGeV::from_tev(e_tev)?;
            reg.explain_process(target, e, &params)?
        } else {
            match reg.explain_br(target, &params) {
                Ok(r) => r,
                Err(XsecError::UnknownBranchingRatio { .. }) => {
                    return Err(format!(
                        "missing required --sqrt-s <TeV> to explain process '{target}' (not found as a branching ratio)"
                    )
                    .into());
                }
                Err(other) => return Err(other.into()),
            }
        };
        return render_single_explain(&report, fmt, io);
    }

    if sqrt_s_tev.is_some() || !params.is_empty() {
        return Err(
            "--sqrt-s and --param are not valid when explaining a lockfile, ledger, or reweight plan"
                .into(),
        );
    }
    if pos.len() == 2 && sample_flag.is_some() {
        return Err("cannot specify both positional <sample> and --sample for 'explain'".into());
    }
    if all && (pos.len() == 2 || sample_flag.is_some()) {
        return Err("cannot combine --all with an explicit sample name for 'explain'".into());
    }

    let file_path = Path::new(&pos[0]);
    let target_sample = if pos.len() == 2 {
        Some(pos[1].as_str())
    } else {
        sample_flag.as_deref()
    };

    let raw = fs::read_to_string(file_path)
        .map_err(|e| format!("failed to read '{}': {e}", file_path.display()))?;
    let schema = peek_json_schema(&raw);

    match schema.as_deref() {
        Some("xsec-ledger/0") => {
            if old_lock_flag.is_some()
                || new_lock_flag.is_some()
                || !old_pack_paths.is_empty()
                || !new_pack_paths.is_empty()
            {
                return Err(
                    "--old-lock, --new-lock, --old-pack, and --new-pack are only valid when explaining a reweight plan"
                        .into(),
                );
            }
            if explain_yield && explain_mc_stat {
                return Err("cannot combine --yield and --mc-stat for 'explain'".into());
            }
            let ledger = NormLedger::from_json_str(&raw)?;
            if explain_mc_stat {
                let lock = lock_flag.as_deref().map(read_lock_file).transpose()?;
                let reg = match lock.as_ref() {
                    Some(lf) => resolve_lock_explain_registry(lf, &pack_paths, offline)?,
                    None => None,
                };
                if all {
                    let mut reports = Vec::with_capacity(ledger.payload.samples.len());
                    for name in ledger.payload.samples.keys() {
                        reports.push(ledger.explain_mc_stat(name, lock.as_ref(), reg.as_ref())?);
                    }
                    let lock_sha = lock
                        .as_ref()
                        .map(|lf| lf.lock_sha256.as_str())
                        .unwrap_or(&ledger.payload.lock_sha256);
                    return render_multi_explain_with_meta(
                        serde_json::json!({
                            "schema": "xsec-explain/unstable",
                            "ledger_sha256": ledger.ledger_sha256,
                            "lock_sha256": lock_sha,
                            "reports": reports,
                        }),
                        &reports,
                        fmt,
                        io,
                    );
                } else if let Some(sample_name) = target_sample {
                    let report =
                        ledger.explain_mc_stat(sample_name, lock.as_ref(), reg.as_ref())?;
                    return render_single_explain(&report, fmt, io);
                } else {
                    return Err(format!(
                        "ledger '{}' requires either <sample>, --sample <name>, or --all",
                        file_path.display()
                    )
                    .into());
                }
            }
            let lock_path = lock_flag.as_deref().ok_or(
                "missing required --lock <xsec.lock.json> when explaining a normalization ledger",
            )?;
            let lock = read_lock_file(lock_path)?;
            let reg = resolve_lock_explain_registry(&lock, &pack_paths, offline)?;
            if all {
                let mut reports = Vec::with_capacity(ledger.payload.samples.len());
                for name in ledger.payload.samples.keys() {
                    let report = if explain_yield {
                        ledger.explain_yield(name, &lock, reg.as_ref())?
                    } else {
                        ledger.explain_sample(name, &lock, reg.as_ref())?
                    };
                    reports.push(report);
                }
                render_multi_explain_with_meta(
                    serde_json::json!({
                        "schema": "xsec-explain/unstable",
                        "ledger_sha256": ledger.ledger_sha256,
                        "lock_sha256": lock.lock_sha256,
                        "reports": reports,
                    }),
                    &reports,
                    fmt,
                    io,
                )
            } else if let Some(sample_name) = target_sample {
                let report = if explain_yield {
                    ledger.explain_yield(sample_name, &lock, reg.as_ref())?
                } else {
                    ledger.explain_sample(sample_name, &lock, reg.as_ref())?
                };
                render_single_explain(&report, fmt, io)
            } else {
                Err(format!(
                    "ledger '{}' requires either <sample>, --sample <name>, or --all",
                    file_path.display()
                )
                .into())
            }
        }
        Some("xsec-reweight/0") => {
            if lock_flag.is_some() || explain_yield || explain_mc_stat {
                return Err(
                    "--lock, --yield, and --mc-stat are only valid when explaining a normalization ledger"
                        .into(),
                );
            }
            let plan = ReweightPlan::from_json_str(&raw)?;
            let old_lock = old_lock_flag.as_deref().map(read_lock_file).transpose()?;
            let new_lock = new_lock_flag.as_deref().map(read_lock_file).transpose()?;
            let (old_reg, new_reg) = resolve_reweight_explain_registries(
                old_lock.as_ref(),
                new_lock.as_ref(),
                &pack_paths,
                &old_pack_paths,
                &new_pack_paths,
                offline,
            )?;
            if all {
                let mut reports = Vec::with_capacity(plan.payload.entries.len());
                for name in plan.payload.entries.keys() {
                    reports.push(plan.explain_sample_with_registries(
                        name,
                        old_lock.as_ref(),
                        new_lock.as_ref(),
                        old_reg.as_ref(),
                        new_reg.as_ref(),
                    )?);
                }
                render_multi_explain_with_meta(
                    serde_json::json!({
                        "schema": "xsec-explain/unstable",
                        "plan_sha256": plan.plan_sha256,
                        "old_sha256": plan.payload.old_sha256,
                        "new_sha256": plan.payload.new_sha256,
                        "reports": reports,
                    }),
                    &reports,
                    fmt,
                    io,
                )
            } else if let Some(sample_name) = target_sample {
                let report = plan.explain_sample_with_registries(
                    sample_name,
                    old_lock.as_ref(),
                    new_lock.as_ref(),
                    old_reg.as_ref(),
                    new_reg.as_ref(),
                )?;
                render_single_explain(&report, fmt, io)
            } else {
                Err(format!(
                    "reweight plan '{}' requires either <sample>, --sample <name>, or --all",
                    file_path.display()
                )
                .into())
            }
        }
        _ => {
            if lock_flag.is_some() || explain_yield || explain_mc_stat {
                return Err(
                    "--lock, --yield, and --mc-stat are only valid when explaining a normalization ledger"
                        .into(),
                );
            }
            if old_lock_flag.is_some()
                || new_lock_flag.is_some()
                || !old_pack_paths.is_empty()
                || !new_pack_paths.is_empty()
            {
                return Err(
                    "--old-lock, --new-lock, --old-pack, and --new-pack are only valid when explaining a reweight plan"
                        .into(),
                );
            }
            if !all && target_sample.is_none() {
                return Err(format!(
                    "lockfile '{}' requires either <sample> or --all (usage: hep-xsec explain <lock.json> <sample> | --all)",
                    file_path.display()
                )
                .into());
            }
            let lock = LockFile::from_json_str(&raw)?;
            let reg = resolve_lock_explain_registry(&lock, &pack_paths, offline)?;
            if all {
                let mut reports = Vec::with_capacity(lock.payload.samples.len());
                for sample in lock.payload.samples.values() {
                    reports.push(sample.explain(&lock, reg.as_ref())?);
                }
                render_multi_explain(&lock.lock_sha256, &reports, fmt, io)
            } else {
                let sample_name = target_sample.unwrap_or_default();
                let sample = lock.payload.samples.get(sample_name).ok_or_else(|| {
                    format!(
                        "sample '{sample_name}' not found in lockfile '{}'",
                        file_path.display()
                    )
                })?;
                let report = sample.explain(&lock, reg.as_ref())?;
                render_single_explain(&report, fmt, io)
            }
        }
    }
}

fn resolve_single_reweight_explain_registry(
    lock: Option<&LockFile>,
    shared_packs: &[PathBuf],
    side_packs: &[PathBuf],
    side_flag: &str,
    offline: bool,
) -> CliResult<Option<PackRegistry>> {
    if offline {
        return Ok(None);
    }
    if lock.is_none() && shared_packs.is_empty() && side_packs.is_empty() {
        return Ok(None);
    }
    let mut all_packs = shared_packs.to_vec();
    all_packs.extend(side_packs.iter().cloned());
    let reg = build_registry(&all_packs)?;
    if let Some(lf) = lock {
        for pack_ed in lf.payload.packs.keys() {
            let mounted = pack_ed
                .split_once('@')
                .is_some_and(|(id, ed)| reg.get_pack(id, ed).is_some());
            if !mounted {
                return Err(format!(
                    "pinned pack '{pack_ed}' is not mounted; pass {side_flag}/--pack <path> or explicit --offline for lock-only mode"
                )
                .into());
            }
        }
    }
    Ok(Some(reg))
}

fn resolve_reweight_explain_registries(
    old_lock: Option<&LockFile>,
    new_lock: Option<&LockFile>,
    shared_packs: &[PathBuf],
    old_packs: &[PathBuf],
    new_packs: &[PathBuf],
    offline: bool,
) -> CliResult<(Option<PackRegistry>, Option<PackRegistry>)> {
    let old_reg = resolve_single_reweight_explain_registry(
        old_lock,
        shared_packs,
        old_packs,
        "--old-pack",
        offline,
    )?;
    let new_reg = resolve_single_reweight_explain_registry(
        new_lock,
        shared_packs,
        new_packs,
        "--new-pack",
        offline,
    )?;
    Ok((old_reg, new_reg))
}

fn resolve_lock_explain_registry(
    lock: &LockFile,
    pack_paths: &[PathBuf],
    offline: bool,
) -> CliResult<Option<PackRegistry>> {
    if offline {
        return Ok(None);
    }
    let reg = build_registry(pack_paths)?;
    for pack_ed in lock.payload.packs.keys() {
        let mounted = pack_ed
            .split_once('@')
            .is_some_and(|(id, ed)| reg.get_pack(id, ed).is_some());
        if !mounted {
            return Err(format!(
                "pinned pack '{pack_ed}' is not mounted; pass --pack <path> or explicit --offline for lock-only mode"
            )
            .into());
        }
    }
    Ok(Some(reg))
}

fn render_single_explain(
    report: &ExplainReport,
    fmt: ExplainFormat,
    io: &mut CliIo<'_>,
) -> CliResult {
    match fmt {
        ExplainFormat::Text => write_trailing_newline(&report.render_text(), io)?,
        ExplainFormat::Latex => write_trailing_newline(&report.render_latex(), io)?,
        ExplainFormat::Json => {
            let rendered = report.render_json()?;
            io.out_line(&rendered)?;
        }
    }
    if !report.check_exact {
        io.err_fmtln(format_args!(
            "error: explain verification DRIFT for '{}': recorded={}, recomputed={}",
            report.title, report.value, report.check_recomputed
        ));
        return Err(CliError::Exit(1));
    }
    Ok(())
}

fn render_multi_explain(
    lock_sha256: &str,
    reports: &[ExplainReport],
    fmt: ExplainFormat,
    io: &mut CliIo<'_>,
) -> CliResult {
    let payload = serde_json::json!({
        "schema": "xsec-explain/unstable",
        "lock_sha256": lock_sha256,
        "reports": reports,
    });
    render_multi_explain_with_meta(payload, reports, fmt, io)
}

fn render_multi_explain_with_meta(
    json_payload: serde_json::Value,
    reports: &[ExplainReport],
    fmt: ExplainFormat,
    io: &mut CliIo<'_>,
) -> CliResult {
    match fmt {
        ExplainFormat::Text => {
            for (idx, r) in reports.iter().enumerate() {
                if idx > 0 {
                    io.out_line("")?;
                }
                write_trailing_newline(&r.render_text(), io)?;
            }
        }
        ExplainFormat::Latex => {
            for (idx, r) in reports.iter().enumerate() {
                if idx > 0 {
                    io.out_line("")?;
                }
                write_trailing_newline(&r.render_latex(), io)?;
            }
        }
        ExplainFormat::Json => io.out_line(&serde_json::to_string_pretty(&json_payload)?)?,
    }
    let drifted: Vec<&str> = reports
        .iter()
        .filter(|r| !r.check_exact)
        .map(|r| r.title.as_str())
        .collect();
    if !drifted.is_empty() {
        io.err_fmtln(format_args!(
            "error: explain verification DRIFT detected for {} item(s): {:?}",
            drifted.len(),
            drifted
        ));
        return Err(CliError::Exit(1));
    }
    Ok(())
}

fn warn_legacy_residual_lock(lock: &LockFile, io: &mut CliIo<'_>) {
    let affected: Vec<&str> = lock
        .payload
        .samples
        .values()
        .filter(|s| {
            s.unc.as_ref().is_some_and(|u| {
                crate::unc::uses_legacy_residual_decomposition(s.process.as_deref(), u)
            })
        })
        .map(|s| s.name.as_str())
        .collect();
    if !affected.is_empty() {
        io.err_fmtln(format_args!(
            "warning: sample(s) [{}] use legacy v0.1.0 residual uncertainty decomposition (BR/scale nuisances may be decorrelated); re-lock with hep-xsec >= 0.2.0 to restore full per-component correlations",
            affected.join(", ")
        ));
    }
}

fn warn_legacy_residual_ledger(ledger: &NormLedger, io: &mut CliIo<'_>) {
    let affected: Vec<&str> = ledger
        .payload
        .samples
        .values()
        .filter(|s| {
            s.unc.as_ref().is_some_and(|u| {
                crate::unc::uses_legacy_residual_decomposition(s.process.as_deref(), u)
            })
        })
        .map(|s| s.name.as_str())
        .collect();
    if !affected.is_empty() {
        io.err_fmtln(format_args!(
            "warning: sample(s) [{}] use legacy v0.1.0 residual uncertainty decomposition (BR/scale nuisances may be decorrelated); re-lock with hep-xsec >= 0.2.0 to restore full per-component correlations",
            affected.join(", ")
        ));
    }
}

fn write_trailing_newline(text: &str, io: &mut CliIo<'_>) -> CliResult {
    io.out_str(text)?;
    if !text.ends_with('\n') {
        io.out_str("\n")?;
    }
    Ok(())
}

// ============================================================================
// Subcommand: packs [list | show <id[@edition]>]
// ============================================================================

fn cmd_packs(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        io.out_line("Usage:")?;
        io.out_line("  hep-xsec packs [list] [--pack <path.toml|json> ...] [--json]")?;
        io.out_line("  hep-xsec packs show <id[@edition]> [--pack <path.toml|json> ...] [--json]")?;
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
            io.out_line("Usage:")?;
            io.out_line("  hep-xsec packs [list] [--pack <path.toml|json> ...] [--json]")?;
            io.out_line(
                "  hep-xsec packs show <id[@edition]> [--pack <path.toml|json> ...] [--json]",
            )?;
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
                return io.out_line(&serde_json::to_string_pretty(&items)?);
            }
            for pack in reg.mounted_packs() {
                let status = pack
                    .superseded_by
                    .as_deref()
                    .map(|s| {
                        format!(
                            " (superseded by {s}; scope: {})",
                            supersession_scope_str(&pack.supersession_scope)
                        )
                    })
                    .unwrap_or_default();
                io.out_fmtln(format_args!(
                    "{}@{}  [{}]  ({} processes, {} BRs){status}",
                    pack.id,
                    pack.edition,
                    pack.license,
                    pack.processes.len(),
                    pack.branching_ratios.len()
                ))?;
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
                return io.out_line(&serde_json::to_string_pretty(&items)?);
            }
            for (idx, pack) in matches.iter().enumerate() {
                if idx > 0 {
                    io.out_line("")?;
                }
                print_pack_details(pack, io)?;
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
        "content_sha256": pack.content_sha256,
        "superseded_by": pack.superseded_by,
        "supersession_scope": pack
            .superseded_by
            .as_ref()
            .map(|_| supersession_scope_str(&pack.supersession_scope)),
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
    }
}

fn print_pack_details(pack: &Pack, io: &mut CliIo<'_>) -> CliResult {
    io.out_fmtln(format_args!("Pack:      {}@{}", pack.id, pack.edition))?;
    io.out_fmtln(format_args!("Schema:    {}", pack.schema))?;
    io.out_fmtln(format_args!("License:   {}", pack.license))?;
    io.out_fmtln(format_args!("SHA-256:   {}", pack.content_sha256))?;
    if let Some(sup) = &pack.superseded_by {
        io.out_fmtln(format_args!(
            "Status:    superseded by {sup} (scope: {})",
            supersession_scope_str(&pack.supersession_scope)
        ))?;
    }
    io.out_fmtln(format_args!("Sources ({}):", pack.sources.len()))?;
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
        io.out_fmtln(format_args!("  - {}{suffix}", src.key))?;
    }
    io.out_fmtln(format_args!("Processes ({}):", pack.processes.len()))?;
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
        io.out_fmtln(format_args!(
            "  - {}  ({} TeV, {}, {}, source={}){alias_str}",
            proc.id,
            proc.sqrt_s.tev(),
            proc.order.label,
            axes_str,
            proc.source
        ))?;
    }
    if !pack.branching_ratios.is_empty() {
        io.out_fmtln(format_args!(
            "Branching ratios ({}):",
            pack.branching_ratios.len()
        ))?;
        for br in &pack.branching_ratios {
            io.out_fmtln(format_args!("  - {}  (source={})", br.id, br.source))?;
        }
    }
    Ok(())
}

// ============================================================================
// Subcommand: lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack ...] [--explain] [--json]
// ============================================================================

fn cmd_lookup(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(
            "Usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--explain] [--json]",
        );
    }

    let mut process: Option<String> = None;
    let mut sqrt_s_tev: Option<f64> = None;
    let mut params: BTreeMap<String, f64> = BTreeMap::new();
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut as_json = false;
    let mut explain = false;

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
        } else if args[i] == "--explain" {
            explain = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(
                "Usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--explain] [--json]",
            );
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

    if explain && !as_json {
        let report = reg.explain_process(&proc_query, e, &params)?;
        return write_trailing_newline(&report.render_text(), io);
    }

    let out = reg.lookup(&proc_query, e, &params)?;
    if !out.auto_resolved_from.is_empty() {
        io.err_fmtln(format_args!(
            "[INFO] XS025 (EDITION_AUTO_RESOLVED): unpinned query '{proc_query}' auto-resolved to {}@{}:{} (filtered superseded edition(s): {}); pin '{}@{}:{}' to silence this notice",
            out.pack.id,
            out.pack.edition,
            out.process.id.slug,
            out.auto_resolved_from.join(", "),
            out.pack.id,
            out.pack.edition,
            out.process.id.slug
        ));
    }
    let tot = out.eval.unc.total()?;

    if as_json {
        let mut obj = serde_json::json!({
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
        if explain {
            let report = reg.explain_process(&proc_query, e, &params)?;
            if let Some(map) = obj.as_object_mut() {
                map.insert("provenance".to_string(), serde_json::to_value(&report)?);
            }
        }
        return io.out_line(&serde_json::to_string_pretty(&obj)?);
    }

    io.out_fmtln(format_args!(
        "{}@{} ({} TeV): {} pb ({} fb)  +{:.2}% / -{:.2}%  [{}]",
        out.process.id,
        out.process.edition,
        out.process.sqrt_s.tev(),
        format_sig_figs(out.eval.xsec.pb(), 6),
        format_sig_figs(out.eval.xsec.fb(), 6),
        tot.up * 100.0,
        tot.down * 100.0,
        out.process.order.label
    ))?;
    if !out.eval.exact_node {
        if let Some(err_pb) = out.eval.interp_err_pb {
            io.out_fmtln(format_args!(
                "  interpolated (est. |PCHIP - linear| = {err_pb:.3e} pb)"
            ))?;
        } else {
            io.out_line("  interpolated (off-node)")?;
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
        io.out_fmtln(format_args!(
            "  components ({:?}): {}",
            out.eval.unc.total_rule,
            parts.join(", ")
        ))?;
    }
    io.out_fmtln(format_args!("  source: {}", out.process.source))?;
    Ok(())
}

// ============================================================================
// Subcommand: lock [xsec.toml] [-o xsec.lock.json] [--pack ...] [--strict] [--explain] [--lint-json]
// ============================================================================

fn cmd_lock(args: &[String], io: &mut CliIo<'_>) -> CliResult {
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
            return io.out_line(
                "Usage: hep-xsec lock [xsec.toml] [-o xsec.lock.json|-] [--pack <path> ...] [--strict] [--explain] [--lint-json] [--canonical]",
            );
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
            io.err_fmtln(format_args!("{json}"));
        } else {
            io.out_line(&json)?;
        }
    } else {
        for diag in &result.lint_report.diagnostics {
            let lvl = match diag.level {
                LintLevel::Deny => "DENY",
                LintLevel::Warn => "WARN",
                LintLevel::Info => "INFO",
                LintLevel::Allow => "ALLOW",
            };
            let sample_tag = diag
                .sample
                .as_deref()
                .map(|s| format!(" [{s}]"))
                .unwrap_or_default();
            io.err_fmtln(format_args!(
                "[{lvl}] {} ({}){sample_tag}: {}",
                diag.code, diag.rule, diag.message
            ));
        }
        if !result.lint_report.suppressed.is_empty() {
            io.err_fmtln(format_args!(
                "Suppressed lints: {}",
                result.lint_report.suppressed.len()
            ));
        }
    }

    let denied = result.lint_report.denied_count();
    if explain {
        let explanation = format_lock_explain(&result.lock, &reg, denied > 0)?;
        if lint_json || to_stdout {
            io.err_str(&explanation);
        } else {
            io.out_str(&explanation)?;
        }
    }

    if denied > 0 {
        return Err(XsecError::LintDenied { denied }.into());
    }

    let lock_json = if canonical {
        result.lock.to_canonical_json()?
    } else {
        let mut pretty = result.lock.to_pretty_json()?;
        pretty.push('\n');
        pretty
    };
    if to_stdout {
        return io.out_str(&lock_json);
    }
    write_output_file(&output_path, &lock_json)?;
    let short8: String = result.lock.lock_sha256.chars().take(8).collect();
    let msg = format!(
        "Wrote {} ({} samples, sha256={short8})",
        output_path.display(),
        result.lock.payload.samples.len()
    );
    if lint_json {
        io.err_fmtln(format_args!("{msg}"));
    } else {
        io.out_line(&msg)?;
    }
    Ok(())
}

fn format_lock_explain(
    lock: &LockFile,
    reg: &PackRegistry,
    allow_explain_errors: bool,
) -> CliResult<String> {
    let mut parts = Vec::with_capacity(lock.payload.samples.len());
    for sample in lock.payload.samples.values() {
        match sample.explain(lock, Some(reg)) {
            Ok(report) => parts.push(report.render_text()),
            Err(err) if allow_explain_errors => {
                parts.push(format!("{} (explain unavailable: {err})\n", sample.name));
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(parts.join("\n"))
}

// ============================================================================
// Subcommand: ledger <ledger.toml|json> --lock <xsec.lock.json> [options...]
// ============================================================================

fn cmd_ledger(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec ledger <ledger.toml|json> --lock <xsec.lock.json> [--pack <path> ...] [--strict] [--canonical] [-o <ledger.lock.json>|-] [--json-report <lint.json>]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut manifest_path: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut json_report_path: Option<PathBuf> = None;
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut strict = false;
    let mut canonical = false;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value(args, i, "--lock")? {
            lock_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            output_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--json-report")? {
            json_report_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if args[i] == "--strict" {
            strict = true;
            i += 1;
        } else if args[i] == "--canonical" {
            canonical = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'ledger'", args[i]).into());
        } else if manifest_path.is_none() {
            manifest_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let manifest_path = manifest_path.ok_or(USAGE)?;
    let lock_path = lock_path.ok_or("missing required --lock <xsec.lock.json> for 'ledger'")?;

    let manifest_text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read '{}': {e}", manifest_path.display()))?;
    let is_json = manifest_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        || manifest_text.trim_start().starts_with('{');
    let manifest = if is_json {
        LedgerManifest::from_json_str(&manifest_text)?
    } else {
        LedgerManifest::from_toml_str(&manifest_text)?
    };

    let lock = read_lock_file(&lock_path)?;
    warn_legacy_residual_lock(&lock, io);
    let reg = resolve_lock_registry_if_needed(&[&lock], &pack_paths)?;
    let opts = LedgerOptions { strict };

    let result = build_ledger(&manifest, &lock, reg.as_ref(), opts)?;
    print_lint_report_stderr(&result.lint_report, io);

    if let Some(report_path) = json_report_path {
        let mut rep_json = result.lint_report.to_json_pretty()?;
        rep_json.push('\n');
        write_output_file(&report_path, &rep_json)?;
    }

    let denied = result.lint_report.denied_count();
    if denied > 0 {
        return Err(XsecError::LintDenied { denied }.into());
    }

    let ledger_json = if canonical {
        result.ledger.to_canonical_json()?
    } else {
        let mut pretty = result.ledger.to_pretty_json()?;
        pretty.push('\n');
        pretty
    };

    match output_path {
        Some(ref path) if path.as_os_str() != "-" => {
            write_output_file(path, &ledger_json)?;
            let short8: String = result.ledger.ledger_sha256.chars().take(8).collect();
            io.out_fmtln(format_args!(
                "Wrote {} ({} samples, sha256={short8})",
                path.display(),
                result.ledger.payload.samples.len()
            ))
        }
        _ => io.out_str(&ledger_json),
    }
}

fn print_lint_report_stderr(report: &crate::LintReport, io: &mut CliIo<'_>) {
    for diag in &report.diagnostics {
        let lvl = match diag.level {
            LintLevel::Deny => "DENY",
            LintLevel::Warn => "WARN",
            LintLevel::Info => "INFO",
            LintLevel::Allow => "ALLOW",
        };
        let sample_tag = diag
            .sample
            .as_deref()
            .map(|s| format!(" [{s}]"))
            .unwrap_or_default();
        io.err_fmtln(format_args!(
            "[{lvl}] {} ({}){sample_tag}: {}",
            diag.code, diag.rule, diag.message
        ));
    }
    if !report.suppressed.is_empty() {
        io.err_fmtln(format_args!(
            "Suppressed lints: {}",
            report.suppressed.len()
        ));
    }
}

// ============================================================================
// Subcommand: reweight <old.lock_or_ledger.json> <new.lock_or_ledger.json> [options...]
// ============================================================================

fn cmd_reweight(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec reweight <old.lock_or_ledger.json> <new.lock_or_ledger.json> [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--match-by name|dataset] [--format text|json|csv|correctionlib] [--allow-partial] [--allow-anchor-change <sample> ...] [--trust-sample-names] [--allow-sumw-change] [--report-only] [-o <out>]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut pos: Vec<PathBuf> = Vec::new();
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut old_pack_paths: Vec<PathBuf> = Vec::new();
    let mut new_pack_paths: Vec<PathBuf> = Vec::new();
    let mut no_bundled_packs = false;
    let mut match_by = MatchMode::Name;
    let mut format = "text".to_string();
    let mut allow_partial = false;
    let mut allow_anchor_change: BTreeSet<String> = BTreeSet::new();
    let mut trust_sample_names = false;
    let mut allow_sumw_change = false;
    let mut report_only = false;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value_any(args, i, &["--format", "-f"])? {
            match val {
                "text" | "json" | "csv" | "correctionlib" => format = val.to_string(),
                other => {
                    return Err(format!(
                        "invalid reweight format '{other}' (expected text, json, csv, or correctionlib)"
                    )
                    .into());
                }
            }
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--match-by")? {
            match_by = parse_match_mode(val)?;
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--old-pack")? {
            old_pack_paths.push(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--new-pack")? {
            new_pack_paths.push(PathBuf::from(val));
            i += step;
        } else if args[i] == "--no-bundled-packs" {
            no_bundled_packs = true;
            i += 1;
        } else if let Some((val, step)) = take_flag_value(args, i, "--allow-anchor-change")? {
            allow_anchor_change.insert(val.to_string());
            i += step;
        } else if let Some((val, step)) = take_flag_value_any(args, i, &["-o", "--output"])? {
            out_path = Some(PathBuf::from(val));
            i += step;
        } else if args[i] == "--allow-partial" {
            allow_partial = true;
            i += 1;
        } else if args[i] == "--trust-sample-names" {
            trust_sample_names = true;
            i += 1;
        } else if args[i] == "--allow-sumw-change" {
            allow_sumw_change = true;
            i += 1;
        } else if args[i] == "--report-only" {
            report_only = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'reweight'", args[i]).into());
        } else {
            pos.push(PathBuf::from(&args[i]));
            i += 1;
        }
    }

    if pos.len() != 2 {
        return Err(USAGE.into());
    }

    let old_raw = fs::read_to_string(&pos[0])
        .map_err(|e| format!("failed to read '{}': {e}", pos[0].display()))?;
    let new_raw = fs::read_to_string(&pos[1])
        .map_err(|e| format!("failed to read '{}': {e}", pos[1].display()))?;

    let old_schema = peek_json_schema(&old_raw);
    let new_schema = peek_json_schema(&new_raw);
    let rw_opts = ReweightOptions::new()
        .with_allow_anchor_change(allow_anchor_change)
        .with_trust_sample_names(trust_sample_names)
        .with_allow_sumw_change(allow_sumw_change)
        .with_match_by(match_by);

    let plan = match (old_schema.as_deref(), new_schema.as_deref()) {
        (Some("xsec-lock/0"), Some("xsec-lock/0")) => {
            let old_lock = LockFile::from_json_str(&old_raw)?;
            let new_lock = LockFile::from_json_str(&new_raw)?;
            let mut all_old_packs = pack_paths.clone();
            all_old_packs.extend(old_pack_paths.iter().cloned());
            let mut all_new_packs = pack_paths.clone();
            all_new_packs.extend(new_pack_paths.iter().cloned());
            let old_reg = resolve_lock_registry_if_needed_with_options(
                &[&old_lock],
                &all_old_packs,
                !no_bundled_packs,
            )?;
            let new_reg = resolve_lock_registry_if_needed_with_options(
                &[&new_lock],
                &all_new_packs,
                !no_bundled_packs,
            )?;
            plan_reweight_with_options(
                &old_lock,
                &new_lock,
                old_reg.as_ref(),
                new_reg.as_ref(),
                &rw_opts,
            )?
        }
        (Some("xsec-ledger/0"), Some("xsec-ledger/0")) => {
            let old_ledger = NormLedger::from_json_str(&old_raw)?;
            let new_ledger = NormLedger::from_json_str(&new_raw)?;
            plan_ledger_reweight_with_options(&old_ledger, &new_ledger, &rw_opts)?
        }
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "cannot reweight across mismatched schemas: '{}' has schema '{a}' while '{}' has schema '{b}' (both inputs must be 'xsec-lock/0' or both 'xsec-ledger/0')",
                pos[0].display(),
                pos[1].display()
            )
            .into());
        }
        (a, b) => {
            return Err(format!(
                "unsupported schema(s) for 'reweight': '{}' ({}) and '{}' ({}) — expected both 'xsec-lock/0' or both 'xsec-ledger/0'",
                pos[0].display(),
                a.unwrap_or("missing/invalid JSON"),
                pos[1].display(),
                b.unwrap_or("missing/invalid JSON"),
            )
            .into());
        }
    };

    let content = match format.as_str() {
        "text" => plan.format_text(),
        "json" => plan.to_json_pretty()?,
        "csv" => match plan.to_csv(allow_partial) {
            Ok(s) => s,
            Err(err @ XsecError::ReweightBlocked { .. }) => {
                io.err_fmtln(format_args!("error: {err}"));
                return Err(CliError::Exit(2));
            }
            Err(err) => return Err(err.into()),
        },
        "correctionlib" => match export_correctionlib_reweight(&plan, allow_partial) {
            Ok(s) => s,
            Err(err @ XsecError::ReweightBlocked { .. }) => {
                io.err_fmtln(format_args!("error: {err}"));
                return Err(CliError::Exit(2));
            }
            Err(err) => return Err(err.into()),
        },
        _ => unreachable!(),
    };

    match out_path {
        Some(ref p) if p.as_os_str() != "-" => {
            let mut out_text = content;
            if !out_text.ends_with('\n') {
                out_text.push('\n');
            }
            write_output_file(p, &out_text)?;
        }
        _ => write_trailing_newline(&content, io)?,
    }

    if matches!(format.as_str(), "text" | "json") && plan.payload.any_must_reskim && !report_only {
        io.err_fmtln(format_args!(
            "error: reweight blocked for {} sample(s) requiring reskim: {:?} (pass --report-only to exit 0 with this report)",
            plan.payload.blocked_samples.len(),
            plan.payload.blocked_samples
        ));
        return Err(CliError::Exit(2));
    }

    Ok(())
}

// ============================================================================
// Subcommand: diff <old.lock.json> <new.lock.json> [--format text|markdown|json] [--exit-code]
// ============================================================================

fn cmd_diff(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json] [--match-by name|dataset] [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--exit-code]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut pos = Vec::new();
    let mut fmt = DiffFormat::Text;
    let mut match_by = MatchMode::Name;
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut old_pack_paths: Vec<PathBuf> = Vec::new();
    let mut new_pack_paths: Vec<PathBuf> = Vec::new();
    let mut no_bundled_packs = false;
    let mut exit_code = false;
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
        } else if let Some((val, step)) = take_flag_value(args, i, "--match-by")? {
            match_by = parse_match_mode(val)?;
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--old-pack")? {
            old_pack_paths.push(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--new-pack")? {
            new_pack_paths.push(PathBuf::from(val));
            i += step;
        } else if args[i] == "--no-bundled-packs" {
            no_bundled_packs = true;
            i += 1;
        } else if args[i] == "--exit-code" {
            exit_code = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'diff'", args[i]).into());
        } else {
            pos.push(PathBuf::from(&args[i]));
            i += 1;
        }
    }

    if pos.len() != 2 {
        return Err(USAGE.into());
    }

    let old = read_lock_file(&pos[0])?;
    let new = read_lock_file(&pos[1])?;
    if !old_pack_paths.is_empty() || !pack_paths.is_empty() || no_bundled_packs {
        let mut all_old = pack_paths.clone();
        all_old.extend(old_pack_paths.iter().cloned());
        let old_reg = build_registry_with_options(&all_old, !no_bundled_packs)?;
        old.verify_lock_packs(&old_reg)?;
    }
    if !new_pack_paths.is_empty() || !pack_paths.is_empty() || no_bundled_packs {
        let mut all_new = pack_paths.clone();
        all_new.extend(new_pack_paths.iter().cloned());
        let new_reg = build_registry_with_options(&all_new, !no_bundled_packs)?;
        new.verify_lock_packs(&new_reg)?;
    }

    let diff = diff_locks_with_options(&old, &new, match_by)?;
    let rendered = diff.format(fmt)?;
    write_trailing_newline(&rendered, io)?;
    if exit_code && !diff.is_empty() {
        return Err(CliError::Exit(1));
    }
    Ok(())
}

// ============================================================================
// Subcommand: export <lock_or_ledger.json> --format json|csv|correctionlib|combine|combine-datacard|fig [options...]
// ============================================================================

fn print_export_usage(io: &mut CliIo<'_>) -> CliResult {
    io.out_line("Usage:")?;
    io.out_line("  hep-xsec export <lock_or_ledger.json> --format json|csv|correctionlib|combine|combine-datacard|fig [--pack <path> ...] [--bin-name <ch>] [--signal <name> ...] [--datacard] [--era-bins] [--process-map <SAMPLE=PROC> ...] [--nuisance-only] [--nuisance-preset default|cms-run3|lhchwg] [--rename-nuisance <OLD=NEW> ...] [--allow-partial] [-o <path>]")?;
    io.out_line("  hep-xsec export --format fig --process <proc> --sqrt-s <TeV> [--param k=v ...] [--scan-axis <axis>] [--unit pb|fb|nb|mb] [--experiment <name>] [--status <text>] [--log-x] [--no-log-y] [--no-split-components] [--x-range <min:max>] [--y-range <min:max>] [--ratio-pad] [--title <text>] [--lumi-label <text>] [--pack <path> ...] [-o <path>]")
}

fn parse_axis_range(flag: &str, raw: &str) -> CliResult<(f64, f64)> {
    let Some((lo_s, hi_s)) = raw.split_once(':') else {
        return Err(format!("invalid {flag} value '{raw}' (expected <min:max>)").into());
    };
    if hi_s.contains(':') {
        return Err(format!("invalid {flag} value '{raw}' (expected <min:max>)").into());
    }
    let lo: f64 = lo_s
        .trim()
        .parse()
        .map_err(|_| format!("invalid minimum '{lo_s}' for {flag}"))?;
    let hi: f64 = hi_s
        .trim()
        .parse()
        .map_err(|_| format!("invalid maximum '{hi_s}' for {flag}"))?;
    if !lo.is_finite() || !hi.is_finite() || lo >= hi {
        return Err(format!("invalid {flag} range '{raw}': requires finite min < max").into());
    }
    Ok((lo, hi))
}

fn cmd_export(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return print_export_usage(io);
    }

    let mut input_path: Option<PathBuf> = None;
    let mut format: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut allow_partial = false;

    // Combine options
    let mut bin_name: Option<String> = None;
    let mut signal_processes: Vec<String> = Vec::new();
    let mut datacard_flag = false;
    let mut era_bins = false;
    let mut process_map: BTreeMap<String, String> = BTreeMap::new();
    let mut nuisance_only = false;
    let mut nuisance_preset = NuisancePreset::Default;
    let mut nuisance_rename: BTreeMap<String, String> = BTreeMap::new();
    let mut used_combine_flags: Vec<&'static str> = Vec::new();

    // Fig options & process-curve mode
    let mut process_query: Option<String> = None;
    let mut sqrt_s_tev: Option<f64> = None;
    let mut params: BTreeMap<String, f64> = BTreeMap::new();
    let mut scan_axis: Option<String> = None;
    let mut fig_opts = FigOptions::default();
    let mut used_fig_flags: Vec<&'static str> = Vec::new();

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
        } else if let Some((val, step)) = take_flag_value(args, i, "--bin-name")? {
            bin_name = Some(val.to_string());
            used_combine_flags.push("--bin-name");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--signal")? {
            signal_processes.push(val.to_string());
            used_combine_flags.push("--signal");
            i += step;
        } else if args[i] == "--datacard" {
            datacard_flag = true;
            used_combine_flags.push("--datacard");
            i += 1;
        } else if args[i] == "--era-bins" {
            era_bins = true;
            used_combine_flags.push("--era-bins");
            i += 1;
        } else if let Some((kv, step)) = take_flag_value(args, i, "--process-map")? {
            let (sample, proc_name) = parse_kv_flag("--process-map", kv, "SAMPLE=PROC")?;
            process_map.insert(sample, proc_name);
            used_combine_flags.push("--process-map");
            i += step;
        } else if args[i] == "--nuisance-only" {
            nuisance_only = true;
            used_combine_flags.push("--nuisance-only");
            i += 1;
        } else if let Some((val, step)) = take_flag_value(args, i, "--nuisance-preset")? {
            nuisance_preset = parse_nuisance_preset(val)?;
            used_combine_flags.push("--nuisance-preset");
            i += step;
        } else if let Some((kv, step)) = take_flag_value(args, i, "--rename-nuisance")? {
            let (old_n, new_n) = parse_kv_flag("--rename-nuisance", kv, "OLD=NEW")?;
            nuisance_rename.insert(old_n, new_n);
            used_combine_flags.push("--rename-nuisance");
            i += step;
        } else if args[i] == "--allow-partial" {
            allow_partial = true;
            i += 1;
        } else if let Some((val, step)) = take_flag_value(args, i, "--process")? {
            process_query = Some(val.to_string());
            used_fig_flags.push("--process");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--sqrt-s")? {
            sqrt_s_tev = Some(
                val.parse()
                    .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?,
            );
            used_fig_flags.push("--sqrt-s");
            i += step;
        } else if let Some((kv, step)) = take_flag_value(args, i, "--param")? {
            let (k, v) = kv
                .split_once('=')
                .ok_or("--param must be formatted as key=value")?;
            let parsed: f64 = v
                .parse()
                .map_err(|_| format!("invalid numeric value '{v}' for --param '{k}'"))?;
            params.insert(k.to_string(), parsed);
            used_fig_flags.push("--param");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--scan-axis")? {
            scan_axis = Some(val.to_string());
            used_fig_flags.push("--scan-axis");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--unit")? {
            fig_opts = fig_opts.with_unit(parse_xsec_unit(val)?);
            used_fig_flags.push("--unit");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--experiment")? {
            fig_opts = fig_opts.with_experiment(val);
            used_fig_flags.push("--experiment");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--status")? {
            fig_opts = fig_opts.with_status(val);
            used_fig_flags.push("--status");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--title")? {
            fig_opts = fig_opts.with_title(val);
            used_fig_flags.push("--title");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--lumi-label")? {
            fig_opts = fig_opts.with_lumi_label(val);
            used_fig_flags.push("--lumi-label");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--x-range")? {
            let (lo, hi) = parse_axis_range("--x-range", val)?;
            fig_opts = fig_opts.with_x_range(lo, hi);
            used_fig_flags.push("--x-range");
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--y-range")? {
            let (lo, hi) = parse_axis_range("--y-range", val)?;
            fig_opts = fig_opts.with_y_range(lo, hi);
            used_fig_flags.push("--y-range");
            i += step;
        } else if args[i] == "--ratio-pad" {
            fig_opts = fig_opts.with_ratio_pad(true);
            used_fig_flags.push("--ratio-pad");
            i += 1;
        } else if args[i] == "--log-x" {
            fig_opts.log_x = true;
            used_fig_flags.push("--log-x");
            i += 1;
        } else if args[i] == "--log-y" {
            fig_opts = fig_opts.with_log_y(true);
            used_fig_flags.push("--log-y");
            i += 1;
        } else if args[i] == "--no-log-y" {
            fig_opts = fig_opts.with_log_y(false);
            used_fig_flags.push("--no-log-y");
            i += 1;
        } else if args[i] == "--no-split-components" {
            fig_opts = fig_opts.with_split_components(false);
            used_fig_flags.push("--no-split-components");
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return print_export_usage(io);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'export'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let fmt = format
        .ok_or("missing required --format json|csv|correctionlib|combine|combine-datacard|fig")?;

    if fmt != "fig" && !used_fig_flags.is_empty() {
        return Err(format!(
            "fig-only option(s) {} are only valid with '--format fig'",
            used_fig_flags.join(", ")
        )
        .into());
    }
    if !matches!(fmt.as_str(), "combine" | "combine-datacard" | "datacard")
        && !used_combine_flags.is_empty()
    {
        return Err(format!(
            "combine-only option(s) {} are only valid with '--format combine' or '--format combine-datacard'",
            used_combine_flags.join(", ")
        )
        .into());
    }

    let mut cb_opts = CombineOptions::new()
        .with_era_bins(era_bins)
        .with_process_map(process_map)
        .with_nuisance_only(nuisance_only)
        .with_nuisance_preset(nuisance_preset)
        .with_nuisance_rename(nuisance_rename);
    if let Some(ch) = bin_name {
        cb_opts = cb_opts.with_bin_name(ch);
    }
    if !signal_processes.is_empty() {
        cb_opts = cb_opts.with_signal_processes(signal_processes);
    }

    let content = if fmt == "fig" && process_query.is_some() {
        if input_path.is_some() {
            return Err(
                "cannot combine a positional lockfile path with --process for 'export --format fig'"
                    .into(),
            );
        }
        let proc_q = process_query.unwrap_or_default();
        let e_tev = sqrt_s_tev.ok_or(
            "missing required --sqrt-s <TeV> when exporting a process curve with --format fig",
        )?;
        let e = SqrtSGeV::from_tev(e_tev)?;
        let reg = build_registry(&pack_paths)?;
        export_fig_process_curve(&reg, &proc_q, e, &params, scan_axis.as_deref(), &fig_opts)?
    } else {
        if process_query.is_some()
            || sqrt_s_tev.is_some()
            || !params.is_empty()
            || scan_axis.is_some()
        {
            return Err(
                "--process, --sqrt-s, --param, and --scan-axis are only valid with '--format fig --process <id>'"
                    .into(),
            );
        }
        let input_path = input_path.ok_or(
            "usage: hep-xsec export <lock_or_ledger.json> --format json|csv|correctionlib|combine|combine-datacard|fig",
        )?;
        let raw = fs::read_to_string(&input_path)
            .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
        let schema = peek_json_schema(&raw);

        match fmt.as_str() {
            "json" => match schema.as_deref() {
                Some("xsec-ledger/0") => {
                    let ledger = NormLedger::from_json_str(&raw)?;
                    export_ledger_json(&ledger)?
                }
                Some("xsec-reweight/0") => {
                    return Err(
                        "--format json requires an 'xsec-lock/0' lockfile or 'xsec-ledger/0' ledger (got 'xsec-reweight/0')"
                            .into(),
                    );
                }
                _ => {
                    let lock = LockFile::from_json_str(&raw)?;
                    let reg = resolve_lock_registry_if_needed(&[&lock], &pack_paths)?;
                    match &reg {
                        Some(r) => export_json_resolved(&lock, r)?,
                        None => export_json(&lock)?,
                    }
                }
            },
            "csv" => match schema.as_deref() {
                Some("xsec-ledger/0") => {
                    let ledger = NormLedger::from_json_str(&raw)?;
                    export_ledger_csv(&ledger)?
                }
                Some("xsec-reweight/0") => {
                    let plan = ReweightPlan::from_json_str(&raw)?;
                    plan.to_csv(allow_partial)?
                }
                _ => {
                    let lock = LockFile::from_json_str(&raw)?;
                    let reg = resolve_lock_registry_if_needed(&[&lock], &pack_paths)?;
                    match &reg {
                        Some(r) => export_csv_resolved(&lock, r)?,
                        None => export_csv(&lock)?,
                    }
                }
            },
            "correctionlib" => match schema.as_deref() {
                Some("xsec-ledger/0") => {
                    let ledger = NormLedger::from_json_str(&raw)?;
                    warn_legacy_residual_ledger(&ledger, io);
                    export_correctionlib_ledger(&ledger)?
                }
                Some("xsec-reweight/0") => {
                    let plan = ReweightPlan::from_json_str(&raw)?;
                    export_correctionlib_reweight(&plan, allow_partial)?
                }
                _ => {
                    let lock = LockFile::from_json_str(&raw)?;
                    warn_legacy_residual_lock(&lock, io);
                    let reg = resolve_lock_registry_if_needed(&[&lock], &pack_paths)?;
                    export_correctionlib_lock(&lock, reg.as_ref())?
                }
            },
            "combine" | "combine-datacard" | "datacard" => {
                let emit_datacard = datacard_flag || fmt != "combine";
                validate_datacard_signal_requirement(emit_datacard, &cb_opts)?;
                let cb = match schema.as_deref() {
                    Some("xsec-ledger/0") => {
                        let ledger = NormLedger::from_json_str(&raw)?;
                        warn_legacy_residual_ledger(&ledger, io);
                        build_combine_from_ledger(&ledger, &cb_opts)?
                    }
                    Some("xsec-reweight/0") => {
                        return Err(
                            "--format combine requires an 'xsec-lock/0' lockfile or 'xsec-ledger/0' ledger (got 'xsec-reweight/0')"
                                .into(),
                        );
                    }
                    _ => {
                        let lock = LockFile::from_json_str(&raw)?;
                        warn_legacy_residual_lock(&lock, io);
                        let reg = resolve_lock_registry_if_needed(&[&lock], &pack_paths)?;
                        build_combine_from_lock(&lock, reg.as_ref(), &cb_opts)?
                    }
                };
                if emit_datacard {
                    export_combine_datacard(&cb, &cb_opts)?
                } else {
                    export_combine_json(&cb)?
                }
            }
            "fig" => {
                if matches!(
                    schema.as_deref(),
                    Some("xsec-ledger/0") | Some("xsec-reweight/0")
                ) {
                    return Err(format!(
                        "--format fig requires an 'xsec-lock/0' lockfile or '--process <id> --sqrt-s <TeV>' (got '{}')",
                        schema.as_deref().unwrap_or("unknown")
                    )
                    .into());
                }
                let lock = LockFile::from_json_str(&raw)?;
                let reg = resolve_lock_registry_if_needed(&[&lock], &pack_paths)?;
                export_fig_lock(&lock, reg.as_ref(), &fig_opts)?
            }
            other => {
                return Err(format!(
                    "invalid export format '{other}' (expected json, csv, correctionlib, combine, combine-datacard, or fig)"
                )
                .into());
            }
        }
    };

    match out_path {
        Some(ref p) if p.as_os_str() != "-" => {
            let mut out_text = content;
            if !out_text.ends_with('\n') {
                out_text.push('\n');
            }
            write_output_file(p, &out_text)
        }
        _ => write_trailing_newline(&content, io),
    }
}

// ============================================================================
// Subcommand: table <xsec.lock.json> --format latex|markdown [options...]
// ============================================================================

fn cmd_table(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec table <xsec.lock.json> --format latex|markdown [--group-by era|process|none] [--units pb|fb|auto] [--rounding sigfig|pdg] [--siunitx] [--longtable] [--provenance-appendix] [--caption <text>] [--bib <refs.bib>] [-o <path>] [--pack <path> ...] [--offline]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut lock_path: Option<PathBuf> = None;
    let mut opts = LatexOptions::default();
    let mut bib_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut offline = false;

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
        } else if let Some((val, step)) = take_flag_value(args, i, "--rounding")? {
            opts = opts.with_rounding(match val.to_ascii_lowercase().as_str() {
                "sigfig" | "sigfig2" => LatexRounding::SigFig2,
                "pdg" | "pdg354" => LatexRounding::Pdg354,
                other => {
                    return Err(
                        format!("invalid --rounding '{other}' (expected pdg or sigfig)").into(),
                    )
                }
            });
            i += step;
        } else if args[i] == "--siunitx" {
            opts.siunitx = true;
            i += 1;
        } else if args[i] == "--longtable" {
            opts.longtable = true;
            i += 1;
        } else if args[i] == "--provenance-appendix" {
            opts = opts.with_provenance_appendix(true);
            i += 1;
        } else if args[i] == "--offline" {
            offline = true;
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
            return io.out_line(USAGE);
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

    let reg = resolve_lock_explain_registry(&lock, &pack_paths, offline)?;
    let rendered = export_table_resolved(&lock, reg.as_ref(), &opts)?;

    match out_path {
        Some(ref path) if path.as_os_str() != "-" => write_output_file(path, &rendered)?,
        _ => io.out_str(&rendered)?,
    }

    if let Some(bib_out) = bib_path {
        let bib = export_bibtex(&lock);
        write_output_file(&bib_out, &bib)?;
    }

    Ok(())
}

// ============================================================================
// Subcommand: import pmg|genxsec|xsdb|susy-wg (Fix 19: explicit --sqrt-s + --license)
// ============================================================================

fn cmd_import(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        io.out_line("Usage:")?;
        io.out_line("  hep-xsec import pmg <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--source-key <key>] [--license <spdx>]")?;
        io.out_line("  hep-xsec import genxsec <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--process <slug>] [--matching none|mlm|fxfx|ckkw|unknown] [--license <spdx>]")?;
        io.out_line("  hep-xsec import xsdb <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--license <spdx>]")?;
        io.out_line("  hep-xsec import susy-wg <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--format auto|fuenfundachtzig|hepi] [--license <spdx>]")?;
        return Ok(());
    }

    match args[0].as_str() {
        "pmg" => cmd_import_pmg(&args[1..], io),
        "genxsec" => cmd_import_genxsec(&args[1..], io),
        "xsdb" => cmd_import_xsdb(&args[1..], io),
        "susy-wg" => cmd_import_susy_wg(&args[1..], io),
        other => Err(format!(
            "unknown import source '{other}' (expected pmg, genxsec, xsdb, or susy-wg)"
        )
        .into()),
    }
}

fn validate_import_license(lic: &str) -> CliResult<&str> {
    let trimmed = lic.trim();
    if trimmed.is_empty() {
        return Err("--license value cannot be empty".into());
    }
    Ok(trimmed)
}

fn build_import_meta(input_path: &Path, raw: &str, license: &str) -> ImportMeta {
    let fname = input_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| input_path.display().to_string());
    ImportMeta::from_content(fname, raw).with_license(license)
}

fn cmd_import_pmg(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import pmg <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--source-key <key>] [--license <spdx>]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "atlas-pmg".to_string();
    let mut edition = "imported".to_string();
    let mut sqrt_s_tev: Option<f64> = None;
    let mut source_key = "ATLAS:PMGxsecDB".to_string();
    let mut license = DEFAULT_IMPORT_LICENSE.to_string();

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
            sqrt_s_tev = Some(
                val.parse()
                    .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?,
            );
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--source-key")? {
            source_key = val.to_string();
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--license")? {
            license = validate_import_license(val)?.to_string();
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import pmg'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or(USAGE)?;
    let sqrt_s_tev = sqrt_s_tev.ok_or(
        "missing required --sqrt-s <TeV> for 'import pmg' (PMG tables do not encode center-of-mass energy; pass e.g. --sqrt-s 13.6)",
    )?;
    let _ = SqrtSGeV::from_tev(sqrt_s_tev)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    let db = PmgDatabase::parse_str(&raw)?;
    let meta = build_import_meta(&input_path, &raw, &license);
    let toml_out = db.to_pack_toml_with_meta(&pack_id, &edition, sqrt_s_tev, &source_key, &meta)?;
    // Verify emitted pack round-trips cleanly through strict xsec-pack/0 parser.
    Pack::from_toml_str(&toml_out, |_| None)?;

    if let Some(out) = output_path {
        write_output_file(&out, &toml_out)?;
        io.out_fmtln(format_args!(
            "Imported {} PMG rows into {}",
            db.len(),
            out.display()
        ))?;
    } else {
        io.out_str(&toml_out)?;
    }
    Ok(())
}

fn cmd_import_genxsec(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import genxsec <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--process <slug>] [--matching none|mlm|fxfx|ckkw|unknown] [--license <spdx>]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "cms-genxsec".to_string();
    let mut edition = "imported".to_string();
    let mut process_slug = "sample".to_string();
    let mut sqrt_s_tev: Option<f64> = None;
    let mut matching = MatchingScheme::Unknown;
    let mut license = DEFAULT_IMPORT_LICENSE.to_string();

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
            sqrt_s_tev = Some(
                val.parse()
                    .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?,
            );
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--matching")? {
            matching = parse_matching_scheme(val)?;
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--license")? {
            license = validate_import_license(val)?.to_string();
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import genxsec'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or(USAGE)?;
    let sqrt_s_tev = sqrt_s_tev.ok_or(
        "missing required --sqrt-s <TeV> for 'import genxsec' (GenXSecAnalyzer logs do not encode center-of-mass energy; pass e.g. --sqrt-s 13.6)",
    )?;
    let _ = SqrtSGeV::from_tev(sqrt_s_tev)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    let report = GenXSecReport::parse_str(&raw)?;
    let meta = build_import_meta(&input_path, &raw, &license);
    let toml_out = report.to_pack_toml_with_meta(
        &pack_id,
        &edition,
        &process_slug,
        sqrt_s_tev,
        matching,
        &meta,
    )?;
    Pack::from_toml_str(&toml_out, |_| None)?;
    if let Some(out) = output_path {
        write_output_file(&out, &toml_out)?;
        io.out_fmtln(format_args!(
            "Imported GenXSecAnalyzer report into {} (process '{pack_id}:{process_slug}')",
            out.display(),
        ))?;
    } else {
        io.out_str(&toml_out)?;
    }
    Ok(())
}

fn cmd_import_xsdb(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import xsdb <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--license <spdx>]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "cms-xsdb".to_string();
    let mut edition = "imported".to_string();
    let mut sqrt_s_tev: Option<f64> = None;
    let mut license = DEFAULT_IMPORT_LICENSE.to_string();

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
            sqrt_s_tev = Some(
                val.parse()
                    .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?,
            );
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--license")? {
            license = validate_import_license(val)?.to_string();
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import xsdb'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or(USAGE)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    let report = parse_xsdb_json(&raw)?;
    if !report.quarantined.is_empty() {
        io.err_fmtln(format_args!(
            "warning: quarantined {} invalid/zero-xsec XSDB record(s)",
            report.quarantined.len()
        ));
        for issue in &report.quarantined {
            io.err_fmtln(format_args!(
                "  - {}: {}",
                issue.process_name, issue.message
            ));
        }
    }
    if !report.warnings.is_empty() {
        io.err_fmtln(format_args!(
            "note: {} XSDB sanitizer warning(s)",
            report.warnings.len()
        ));
    }

    let resolved_sqrt_s = match sqrt_s_tev {
        Some(e) => {
            let _ = SqrtSGeV::from_tev(e)?;
            e
        }
        None => infer_xsdb_energy_tev(&report.records).ok_or(
            "missing required --sqrt-s <TeV> for 'import xsdb' (XSDB input does not declare a single unambiguous energy across all records; pass e.g. --sqrt-s 13.6)",
        )?,
    };

    let meta = build_import_meta(&input_path, &raw, &license);
    let toml_out = report.to_pack_toml_with_meta(&pack_id, &edition, resolved_sqrt_s, &meta)?;
    Pack::from_toml_str(&toml_out, |_| None)?;
    if let Some(out) = output_path {
        write_output_file(&out, &toml_out)?;
        io.out_fmtln(format_args!(
            "Imported {} valid XSDB record(s) into {} ({} quarantined)",
            report.records.len(),
            out.display(),
            report.quarantined.len()
        ))?;
    } else {
        io.out_str(&toml_out)?;
    }
    Ok(())
}

fn infer_xsdb_energy_tev(records: &[crate::import::XsdbRecord]) -> Option<f64> {
    if records.is_empty() {
        return None;
    }
    let mut canonical_gev: Option<(u32, f64)> = None;
    for rec in records {
        let e = rec.energy_tev?;
        let gev = SqrtSGeV::from_tev(e).ok()?.gev();
        match canonical_gev {
            None => canonical_gev = Some((gev, e)),
            Some((prev_gev, _)) if prev_gev == gev => {}
            Some(_) => return None,
        }
    }
    canonical_gev.map(|(_, e)| e)
}

fn cmd_import_susy_wg(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import susy-wg <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--format auto|fuenfundachtzig|hepi] [--license <spdx>]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut pack_id = "lhc-susy-wg".to_string();
    let mut edition = "imported".to_string();
    let mut sqrt_s_tev: Option<f64> = None;
    let mut format = "auto".to_string();
    let mut license = DEFAULT_IMPORT_LICENSE.to_string();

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
            sqrt_s_tev = Some(
                val.parse()
                    .map_err(|_| format!("invalid --sqrt-s value '{val}'"))?,
            );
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
        } else if let Some((val, step)) = take_flag_value(args, i, "--license")? {
            license = validate_import_license(val)?.to_string();
            i += step;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'import susy-wg'", args[i]).into());
        } else if input_path.is_none() {
            input_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    let input_path = input_path.ok_or(USAGE)?;
    let raw = fs::read_to_string(&input_path)
        .map_err(|e| format!("failed to read '{}': {e}", input_path.display()))?;
    let resolved_sqrt_s = match sqrt_s_tev {
        Some(e) => {
            let _ = SqrtSGeV::from_tev(e)?;
            e
        }
        None => infer_susy_wg_energy_tev(&raw)?.ok_or(
            "missing required --sqrt-s <TeV> for 'import susy-wg' (input JSON carries no unambiguous embedded energy; pass e.g. --sqrt-s 13.0 or --sqrt-s 13.6)",
        )?,
    };

    let fmt = match format.as_str() {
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
    let meta = build_import_meta(&input_path, &raw, &license);
    let imported =
        import_susy_wg_json_with_meta(&raw, &pack_id, &edition, resolved_sqrt_s, fmt, &meta)?;
    if imported.skipped_points > 0 {
        io.err_fmtln(format_args!(
            "warning: skipped {} invalid (NaN/non-positive) SUSY-WG grid point(s)",
            imported.skipped_points
        ));
    }
    Pack::from_toml_str(&imported.pack_toml, |k| {
        imported.tables.get(k).map(String::as_str)
    })?;

    if let Some(out) = output_path {
        let base_dir = out.parent().unwrap_or_else(|| Path::new("."));
        for (rel_path, csv_content) in &imported.tables {
            validate_relative_subpath(rel_path, &out, "CSV table")?;
            write_output_file(&base_dir.join(rel_path), csv_content)?;
        }
        write_output_file(&out, &imported.pack_toml)?;
        io.out_fmtln(format_args!(
            "Imported {} SUSY-WG process(es) (+ {} CSV table(s)) into {}",
            imported.process_count,
            imported.tables.len(),
            out.display()
        ))?;
    } else {
        if !imported.tables.is_empty() {
            io.err_fmtln(format_args!(
                "warning: {} companion CSV table(s) were generated; pass -o <pack.toml> to write them to disk",
                imported.tables.len()
            ));
        }
        io.out_str(&imported.pack_toml)?;
    }
    Ok(())
}

fn infer_susy_wg_energy_tev(raw: &str) -> CliResult<Option<f64>> {
    let sanitized = crate::import::susy_wg::sanitize_bare_nonfinite_json(raw);
    let root: serde_json::Value = serde_json::from_str(&sanitized)?;
    let objs: Vec<&serde_json::Map<String, serde_json::Value>> = match &root {
        serde_json::Value::Object(m) => vec![m],
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                return Ok(None);
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(m) = item.as_object() else {
                    return Ok(None);
                };
                out.push(m);
            }
            out
        }
        _ => return Ok(None),
    };

    let mut canonical: Option<(u32, f64)> = None;
    for obj in objs {
        let Some(tev) = extract_susy_obj_energy_tev(obj) else {
            return Ok(None);
        };
        let Ok(gev) = SqrtSGeV::from_tev(tev).map(SqrtSGeV::gev) else {
            return Ok(None);
        };
        match canonical {
            None => canonical = Some((gev, tev)),
            Some((prev_gev, _)) if prev_gev == gev => {}
            Some(_) => return Ok(None),
        }
    }
    Ok(canonical.map(|(_, tev)| tev))
}

fn extract_susy_obj_energy_tev(obj: &serde_json::Map<String, serde_json::Value>) -> Option<f64> {
    const GEV_KEYS: &[&str] = &[
        "energy_GeV",
        "energy_gev",
        "Ecom [GeV]",
        "ecom_GeV",
        "ecom_gev",
        "sqrt_s_GeV",
        "sqrt_s_gev",
    ];
    const TEV_KEYS: &[&str] = &[
        "energy_TeV",
        "energy_tev",
        "Ecom [TeV]",
        "ecom_TeV",
        "ecom_tev",
        "sqrt_s_TeV",
        "sqrt_s_tev",
    ];
    const AUTO_KEYS: &[&str] = &["energy", "Ecom", "ecom"];

    for &k in GEV_KEYS {
        if let Some(v) = obj.get(k) {
            if let Some(tev) = parse_json_energy_tev(v, Some(false)) {
                return Some(tev);
            }
        }
    }
    for &k in TEV_KEYS {
        if let Some(v) = obj.get(k) {
            if let Some(tev) = parse_json_energy_tev(v, Some(true)) {
                return Some(tev);
            }
        }
    }
    for &k in AUTO_KEYS {
        if let Some(v) = obj.get(k) {
            if let Some(tev) = parse_json_energy_tev(v, None) {
                return Some(tev);
            }
        }
    }
    None
}

fn parse_json_energy_tev(val: &serde_json::Value, assume_tev: Option<bool>) -> Option<f64> {
    match val {
        serde_json::Value::Number(n) => {
            let v = n.as_f64()?;
            if !v.is_finite() || v <= 0.0 {
                return None;
            }
            Some(match assume_tev {
                Some(true) => v,
                Some(false) => v / 1000.0,
                None => {
                    if v >= 500.0 {
                        v / 1000.0
                    } else {
                        v
                    }
                }
            })
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let lc = trimmed.to_ascii_lowercase();
            let (num_str, is_tev) = if lc.ends_with("tev") {
                (trimmed[..trimmed.len() - 3].trim(), Some(true))
            } else if lc.ends_with("gev") {
                (trimmed[..trimmed.len() - 3].trim(), Some(false))
            } else {
                (trimmed, assume_tev)
            };
            let v: f64 = num_str.parse().ok()?;
            if !v.is_finite() || v <= 0.0 {
                return None;
            }
            Some(match is_tev {
                Some(true) => v,
                Some(false) => v / 1000.0,
                None => {
                    if v >= 500.0 {
                        v / 1000.0
                    } else {
                        v
                    }
                }
            })
        }
        _ => None,
    }
}

// ============================================================================
// Subcommands: check & audit
// ============================================================================

fn cmd_check(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io
            .out_line("Usage: hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]");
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
            return io.out_line(
                "Usage: hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]",
            );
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
    let fmt = parse_table_format(&format)?;
    let report = check_table_str(&raw, fmt)?;
    if as_json {
        io.out_line(&report.to_json_pretty()?)?;
    } else {
        io.out_str(&report.to_text())?;
    }
    if report.has_errors() {
        return Err("table check found error-level issue(s)".into());
    }
    Ok(())
}

fn cmd_audit(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec audit <table.csv|json> --against <xsec.lock.json> [--pack <path> ...] [--format auto|csv|json] [--rel-tol <f64>] [--unc-tol <f64>] [--json]";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return io.out_line(USAGE);
    }

    let mut table_path: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut pack_paths: Vec<PathBuf> = Vec::new();
    let mut format = "auto".to_string();
    let mut rel_tol = 1e-4_f64;
    let mut unc_tol = 0.01_f64;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        if let Some((val, step)) = take_flag_value(args, i, "--against")? {
            lock_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_flag_value(args, i, "--pack")? {
            pack_paths.push(PathBuf::from(val));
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
        } else if let Some((val, step)) = take_flag_value(args, i, "--unc-tol")? {
            unc_tol = val
                .parse()
                .map_err(|_| format!("invalid --unc-tol value '{val}'"))?;
            i += step;
        } else if args[i] == "--json" {
            as_json = true;
            i += 1;
        } else if matches!(args[i].as_str(), "-h" | "--help") {
            return io.out_line(USAGE);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for 'audit'", args[i]).into());
        } else if table_path.is_none() {
            table_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{}'", args[i]).into());
        }
    }

    if !unc_tol.is_finite() || unc_tol < 0.0 {
        return Err(XsecError::InvalidValue {
            field: "unc_rel_tol",
            value: unc_tol,
            reason: "must be finite and >= 0",
        }
        .into());
    }

    let table_path =
        table_path.ok_or("usage: hep-xsec audit <table.csv|json> --against <xsec.lock.json>")?;
    let lock_path = lock_path.ok_or("missing required --against <xsec.lock.json>")?;
    let raw = fs::read_to_string(&table_path)
        .map_err(|e| format!("failed to read '{}': {e}", table_path.display()))?;
    let lock = read_lock_file(&lock_path)?;
    warn_legacy_residual_lock(&lock, io);
    let reg = resolve_lock_registry_if_needed(&[&lock], &pack_paths)?;
    let fmt = parse_table_format(&format)?;
    let report =
        audit_table_against_lock_full(&raw, fmt, &lock, reg.as_ref(), rel_tol, Some(unc_tol))?;
    if as_json {
        io.out_line(&report.to_json_pretty()?)?;
    } else {
        io.out_str(&report.to_text())?;
    }
    if report.has_mismatches() {
        return Err(
            "table audit detected drift or missing/invalid entries against lockfile".into(),
        );
    }
    Ok(())
}

fn parse_table_format(raw: &str) -> CliResult<TableFormat> {
    match raw {
        "auto" => Ok(TableFormat::Auto),
        "csv" => Ok(TableFormat::Csv),
        "json" => Ok(TableFormat::Json),
        other => Err(format!("invalid --format '{other}' (expected auto, csv, or json)").into()),
    }
}

// ============================================================================
// Filesystem & Argument Helpers (CLI-only — gated behind #[cfg(feature = "cli")])
// ============================================================================

fn build_registry_with_options(
    extra_packs: &[PathBuf],
    include_bundled: bool,
) -> CliResult<PackRegistry> {
    let mut reg = if include_bundled {
        #[cfg(feature = "bundled-packs")]
        {
            crate::bundled_registry()?
        }
        #[cfg(not(feature = "bundled-packs"))]
        {
            PackRegistry::new()
        }
    } else {
        PackRegistry::new()
    };

    for path in extra_packs {
        let pack = load_pack_from_path(path)?;
        reg.mount(pack)?;
    }
    reg.check_alias_uniqueness()?;
    Ok(reg)
}

fn build_registry(extra_packs: &[PathBuf]) -> CliResult<PackRegistry> {
    build_registry_with_options(extra_packs, true)
}

fn load_pack_from_path(path: &Path) -> CliResult<Pack> {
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
        if let Some((key_path, bad)) = crate::sample::find_non_finite_toml_float(&tv, "") {
            return Err(format!(
                "pack '{}' contains non-finite float ({bad}) at TOML key '{key_path}'",
                path.display()
            )
            .into());
        }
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

fn validate_relative_subpath(rel: &str, owner: &Path, kind: &str) -> CliResult {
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

fn read_lock_file(path: &Path) -> CliResult<LockFile> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read lockfile '{}': {e}", path.display()))?;
    Ok(LockFile::from_json_str(&text)?)
}

fn peek_json_schema(raw: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    val.get("schema")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

fn resolve_lock_registry_if_needed_with_options(
    locks: &[&LockFile],
    pack_paths: &[PathBuf],
    include_bundled: bool,
) -> CliResult<Option<PackRegistry>> {
    let has_off_node = locks.iter().any(|lock| {
        lock.payload
            .samples
            .values()
            .any(|s| !s.exact_node && s.xsec_pb.is_none())
    });
    if has_off_node || !pack_paths.is_empty() || !include_bundled {
        Ok(Some(build_registry_with_options(
            pack_paths,
            include_bundled,
        )?))
    } else {
        Ok(None)
    }
}

fn resolve_lock_registry_if_needed(
    locks: &[&LockFile],
    pack_paths: &[PathBuf],
) -> CliResult<Option<PackRegistry>> {
    resolve_lock_registry_if_needed_with_options(locks, pack_paths, true)
}

fn parse_match_mode(raw: &str) -> CliResult<MatchMode> {
    match raw.to_ascii_lowercase().as_str() {
        "name" => Ok(MatchMode::Name),
        "dataset" => Ok(MatchMode::Dataset),
        other => Err(format!("invalid --match-by '{other}' (expected name or dataset)").into()),
    }
}

fn parse_nuisance_preset(raw: &str) -> CliResult<NuisancePreset> {
    match raw.to_ascii_lowercase().as_str() {
        "default" => Ok(NuisancePreset::Default),
        "cms-run3" | "cms_run3" => Ok(NuisancePreset::CmsRun3),
        "lhchwg" => Ok(NuisancePreset::Lhchwg),
        other => Err(format!(
            "invalid --nuisance-preset '{other}' (expected default, cms-run3, or lhchwg)"
        )
        .into()),
    }
}

fn parse_kv_flag(flag: &str, raw: &str, placeholder: &str) -> CliResult<(String, String)> {
    let Some((lhs, rhs)) = raw.split_once('=') else {
        return Err(format!("{flag} must be formatted as {placeholder}").into());
    };
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    if lhs.is_empty() || rhs.is_empty() {
        return Err(format!(
            "{flag} requires non-empty key and value ({placeholder}), got '{raw}'"
        )
        .into());
    }
    Ok((lhs.to_string(), rhs.to_string()))
}

fn validate_datacard_signal_requirement(emit_datacard: bool, opts: &CombineOptions) -> CliResult {
    if emit_datacard && !opts.nuisance_only && opts.signal_processes.is_empty() {
        return Err(XsecError::ExportError(
            "Combine datacard export requires at least one explicit signal process (pass --signal <name>, or --nuisance-only)"
                .to_string(),
        )
        .into());
    }
    Ok(())
}

fn parse_xsec_unit(raw: &str) -> CliResult<XsecUnit> {
    match raw.to_ascii_lowercase().as_str() {
        "pb" => Ok(XsecUnit::Pb),
        "fb" => Ok(XsecUnit::Fb),
        "nb" => Ok(XsecUnit::Nb),
        "mb" => Ok(XsecUnit::Mb),
        other => Err(format!("invalid --unit '{other}' (expected pb, fb, nb, or mb)").into()),
    }
}

fn write_output_file(path: &Path, content: &str) -> CliResult {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
        }
    }
    fs::write(path, content)
        .map_err(|e| format!("failed to write '{}': {e}", path.display()).into())
}

fn take_flag_value<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
) -> CliResult<Option<(&'a str, usize)>> {
    take_flag_value_any(args, idx, &[flag])
}

fn take_flag_value_any<'a>(
    args: &'a [String],
    idx: usize,
    flags: &[&str],
) -> CliResult<Option<(&'a str, usize)>> {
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

fn parse_matching_scheme(raw: &str) -> CliResult<MatchingScheme> {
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

fn print_usage(io: &mut CliIo<'_>) -> CliResult {
    io.out_fmtln(format_args!(
        "hep-xsec {VERSION} — Offline-first particle physics cross-section toolkit"
    ))?;
    io.out_line("")?;
    io.out_line("Usage:")?;
    io.out_line("  hep-xsec packs [list | show <id[@edition]>] [--pack <path> ...] [--json]")?;
    io.out_line(
        "  hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--explain] [--json]",
    )?;
    io.out_line(
        "  hep-xsec explain <process|br> [--sqrt-s <TeV>] [--param k=v ...] [--format text|latex|json] [--pack <path> ...]",
    )?;
    io.out_line(
        "  hep-xsec explain <lock|ledger|reweight.json> <sample|--sample <name>|--all> [--lock <lock.json>] [--yield | --mc-stat] [--old-lock <old.json>] [--new-lock <new.json>] [--old-pack <path> ...] [--new-pack <path> ...] [--format text|latex|json] [--pack <path> ...] [--offline]",
    )?;
    io.out_line("  hep-xsec about [--json] [--pack <path> ...]")?;
    io.out_line(
        "  hep-xsec lock [xsec.toml] [-o xsec.lock.json|-] [--pack <path> ...] [--strict] [--explain] [--lint-json] [--canonical]",
    )?;
    io.out_line(
        "  hep-xsec ledger <ledger.toml|json> --lock <xsec.lock.json> [--pack <path> ...] [--strict] [--canonical] [-o <ledger.lock.json>|-] [--json-report <lint.json>]",
    )?;
    io.out_line(
        "  hep-xsec reweight <old.lock_or_ledger.json> <new.lock_or_ledger.json> [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--match-by name|dataset] [--format text|json|csv|correctionlib] [--allow-partial] [--allow-anchor-change <sample> ...] [--trust-sample-names] [--allow-sumw-change] [--report-only] [-o <path>]",
    )?;
    io.out_line(
        "  hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json] [--match-by name|dataset] [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--exit-code]",
    )?;
    io.out_line(
        "  hep-xsec export <lock_or_ledger.json> --format json|csv|correctionlib|combine|combine-datacard|fig [--pack <path> ...] [--process <proc> --sqrt-s <TeV> ...] [--x-range <min:max>] [--y-range <min:max>] [--ratio-pad] [--bin-name <ch>] [--signal <name> ...] [--era-bins] [--process-map <SAMPLE=PROC> ...] [--nuisance-only] [--nuisance-preset default|cms-run3|lhchwg] [--rename-nuisance <OLD=NEW> ...] [-o <path>]",
    )?;
    io.out_line("  hep-xsec table <xsec.lock.json> --format latex|markdown [--group-by era|process|none] [--units pb|fb|auto] [--rounding sigfig|pdg] [--siunitx] [--longtable] [--provenance-appendix] [--caption <text>] [--bib <refs.bib>] [-o <path>] [--pack <path> ...] [--offline]")?;
    io.out_line(
        "  hep-xsec import <pmg|genxsec|xsdb|susy-wg> <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--license <spdx>] [options...]",
    )?;
    io.out_line("  hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]")?;
    io.out_line("  hep-xsec audit <table.csv|json> --against <xsec.lock.json> [--pack <path> ...] [--format auto|csv|json] [--rel-tol <f64>] [--unc-tol <f64>] [--json]")?;
    io.out_line("")?;
    io.out_line("Options:")?;
    io.out_line("  -h, --help      Print help information")?;
    io.out_line("  -V, --version   Print version information")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn run_captured(args: &[&str]) -> (i32, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli_args_with_io(&svec(args), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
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
    fn sig_fig_formatting_never_truncates_small_xsecs_to_zero() {
        assert_eq!(format_sig_figs(923.6, 6), "923.6");
        assert_eq!(format_sig_figs(923600.0, 6), "923600");
        assert_eq!(format_sig_figs(52.17, 6), "52.17");
        assert_eq!(format_sig_figs(1.23456789, 6), "1.23457");
        assert_eq!(format_sig_figs(0.001234567, 6), "0.00123457");
        assert_eq!(format_sig_figs(1e-9, 6), "1e-9");
        assert_eq!(format_sig_figs(1.23456e-9, 6), "1.23456e-9");
        assert_eq!(format_sig_figs(1e6, 6), "1e6");
        assert_eq!(format_sig_figs(1.234567e6, 6), "1.23457e6");
        assert_eq!(format_sig_figs(0.0009999999, 6), "0.001");
        assert_eq!(format_sig_figs(999999.9, 6), "1e6");
        assert_eq!(format_sig_figs(0.0, 6), "0");
        assert_eq!(format_sig_figs(-0.125, 6), "-0.125");
    }

    #[test]
    fn broken_pipe_on_stdout_exits_zero_without_panic() {
        let mut out = BrokenPipeWriter;
        let mut err = Vec::new();
        let code = run_cli_args_with_io(&svec(&["--help"]), &mut out, &mut err);
        assert_eq!(code, 0);
        assert!(err.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_os_argument_returns_exit_code_2_without_panic() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli_os_with_io(vec![OsString::from("hep-xsec"), bad], &mut out, &mut err);
        assert_eq!(code, 2);
        let err_str = String::from_utf8(err).unwrap();
        assert!(err_str.contains("non-UTF-8"), "{err_str}");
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
    fn cli_end_to_end_lock_diff_export_table_packs_explain_about_and_imports() {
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
process = "lhc-higgs-wg@interim-2024:wph"
params = { m_h = 125.0 }
generator = { xsec_pb = 0.89, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();

        // packs list & show + lookup + lookup --explain
        assert_eq!(run_captured(&["packs"]).0, 0);
        assert_eq!(run_captured(&["packs", "list"]).0, 0);
        assert_eq!(run_captured(&["packs", "show", "lhc-top@2026.12"]).0, 0);
        let (code, lk_out, _) = run_captured(&["lookup", "lhc-top:ttbar", "--sqrt-s", "13.6"]);
        assert_eq!(code, 0);
        assert!(lk_out.contains("923.6 pb (923600 fb)"), "{lk_out}");

        let (code, lk_exp_out, _) =
            run_captured(&["lookup", "lhc-top:ttbar", "--sqrt-s", "13.6", "--explain"]);
        assert_eq!(code, 0);
        let (code, exp_proc_out, _) =
            run_captured(&["explain", "lhc-top:ttbar", "--sqrt-s", "13.6"]);
        assert_eq!(code, 0);
        assert_eq!(lk_exp_out, exp_proc_out);
        assert!(exp_proc_out.contains("check: recomputed"), "{exp_proc_out}");

        // explain BR (auto-detected without --sqrt-s) in text, latex, json
        let (code, br_txt, _) = run_captured(&["explain", "pdg-br:w_to_lnu"]);
        assert_eq!(code, 0);
        assert!(br_txt.contains("pdg-br@2026:w_to_lnu"), "{br_txt}");
        let (code, br_tex, _) = run_captured(&["explain", "pdg-br:w_to_lnu", "--format", "latex"]);
        assert_eq!(code, 0);
        assert!(br_tex.contains("\\begin{align*}"), "{br_tex}");
        let (code, br_json, _) = run_captured(&["explain", "pdg-br:w_to_lnu", "--format", "json"]);
        assert_eq!(code, 0);
        let br_val: serde_json::Value = serde_json::from_str(&br_json).unwrap();
        assert_eq!(br_val["schema"], "xsec-explain/unstable");

        // about text & json
        let (code, about_txt, _) = run_captured(&["about"]);
        assert_eq!(code, 0);
        assert!(about_txt.contains(&format!("hep-xsec {VERSION}")));
        assert!(about_txt.contains("lhc-top@2026.12"));
        let (code, about_json, _) = run_captured(&["about", "--json"]);
        assert_eq!(code, 0);
        let about_val: serde_json::Value = serde_json::from_str(&about_json).unwrap();
        assert_eq!(about_val["version"], VERSION);
        assert!(about_val["packs"].as_array().unwrap().len() >= 3);

        // lock v1 and v2
        let (code, lock1_out, _) = run_captured(&[
            "lock",
            manifest1.to_str().unwrap(),
            "-o",
            lock1.to_str().unwrap(),
            "--explain",
        ]);
        assert_eq!(code, 0);
        assert!(lock1_out.contains("TT_2L2Nu"), "{lock1_out}");
        assert!(lock1_out.contains("check: recomputed"), "{lock1_out}");
        assert_eq!(
            run_captured(&[
                "lock",
                manifest2.to_str().unwrap(),
                "-o",
                lock2.to_str().unwrap(),
                "--lint-json",
            ])
            .0,
            0
        );

        // explain <lock.json> <sample> and --all
        let (code, exp_samp, _) = run_captured(&["explain", lock2.to_str().unwrap(), "TT_2L2Nu"]);
        assert_eq!(code, 0);
        assert!(exp_samp.contains("TT_2L2Nu"), "{exp_samp}");
        assert!(exp_samp.contains("check: recomputed"), "{exp_samp}");

        let (code, exp_all_json, _) = run_captured(&[
            "explain",
            lock2.to_str().unwrap(),
            "--all",
            "--format",
            "json",
        ]);
        assert_eq!(code, 0);
        let exp_all_val: serde_json::Value = serde_json::from_str(&exp_all_json).unwrap();
        assert_eq!(exp_all_val["reports"].as_array().unwrap().len(), 2);

        // diff v1 -> v2 in all 3 formats + --exit-code
        for fmt in ["text", "markdown", "json"] {
            assert_eq!(
                run_captured(&[
                    "diff",
                    lock1.to_str().unwrap(),
                    lock2.to_str().unwrap(),
                    "--format",
                    fmt,
                ])
                .0,
                0
            );
        }
        let (code, _, err) = run_captured(&[
            "diff",
            lock1.to_str().unwrap(),
            lock2.to_str().unwrap(),
            "--exit-code",
        ]);
        assert_eq!(code, 1);
        assert!(
            err.is_empty(),
            "diff --exit-code should not write stderr: {err}"
        );
        let (code, _, _) = run_captured(&[
            "diff",
            lock1.to_str().unwrap(),
            lock1.to_str().unwrap(),
            "--exit-code",
        ]);
        assert_eq!(code, 0);

        // export json & csv
        assert_eq!(
            run_captured(&[
                "export",
                lock2.to_str().unwrap(),
                "--format",
                "json",
                "-o",
                exp_json.to_str().unwrap(),
            ])
            .0,
            0
        );
        assert_eq!(
            run_captured(&[
                "export",
                lock2.to_str().unwrap(),
                "--format",
                "csv",
                "-o",
                exp_csv.to_str().unwrap(),
            ])
            .0,
            0
        );
        assert!(fs::read_to_string(&exp_json)
            .unwrap()
            .contains("\"xsec-export/0\""));
        assert!(fs::read_to_string(&exp_csv)
            .unwrap()
            .starts_with("name,dataset,sqrt_s_tev,xsec_pb"));

        // table + bib
        assert_eq!(
            run_captured(&[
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
            ])
            .0,
            0
        );
        let tex_out = fs::read_to_string(&tab_tex).unwrap();
        let bib_out = fs::read_to_string(&tab_bib).unwrap();
        assert!(tex_out.contains("\\begin{longtable}"));
        assert!(bib_out.contains("@article{Czakon:2013goa,"));
        assert!(bib_out.contains("@techreport{LHCHWG:2024interim,"));

        // Custom --pack with sibling CSV table + tiny 1e-9 pb sig-fig verification (Fix 23)
        let pack_dir = base.join("custom_pack");
        fs::create_dir_all(&pack_dir).unwrap();
        fs::write(pack_dir.join("grid.csv"), "m_x,xsec\n100,10.0\n200,1e-9\n").unwrap();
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
        let (code, tiny_out, _) = run_captured(&[
            "lookup",
            "custom-cli:scalar_x",
            "--sqrt-s",
            "13.6",
            "--param",
            "m_x=200",
            "--pack",
            custom_pack_toml.to_str().unwrap(),
        ]);
        assert_eq!(code, 0);
        assert!(tiny_out.contains("1e-9 pb"), "{tiny_out}");
        assert!(!tiny_out.contains("0.000000 pb"), "{tiny_out}");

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
        assert_eq!(
            run_captured(&[
                "lock",
                bad_manifest.to_str().unwrap(),
                "-o",
                bad_lock.to_str().unwrap(),
            ])
            .0,
            1
        );
        assert!(!bad_lock.exists());

        // Fix 19: import pmg MUST fail without --sqrt-s, succeed with --sqrt-s and --license.
        let pmg_in = base.join("PMGxsecDB_mc23.txt");
        let pmg_out = base.join("pmg_pack.toml");
        fs::write(
            &pmg_in,
            "dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag\n\
             410470 PhPy8EG_ttbar 729.77 0.54382 1.139756 0.048 -0.056 PowhegPythia8EvtGen e6337\n",
        )
        .unwrap();
        let (code, _, err) = run_captured(&["import", "pmg", pmg_in.to_str().unwrap()]);
        assert_eq!(code, 1);
        assert!(err.contains("--sqrt-s"), "{err}");

        assert_eq!(
            run_captured(&[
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
            ])
            .0,
            0
        );
        assert!(pmg_out.exists());
        let pmg_written = fs::read_to_string(&pmg_out).unwrap();
        assert!(pmg_written.contains("license = \"LicenseRef-Unspecified\""));
        assert_eq!(
            run_captured(&[
                "lookup",
                "atlas-pmg-cli:dsid_410470_e6337",
                "--sqrt-s",
                "13.6",
                "--pack",
                pmg_out.to_str().unwrap(),
            ])
            .0,
            0
        );

        // Fix 19: import genxsec, xsdb (no energy), susy-wg (no energy) all fail without --sqrt-s.
        let genxsec_in = base.join("genxsec.log");
        fs::write(
            &genxsec_in,
            "After filter: final cross section = 1.234e+02 +- 5.0e-01 pb\n",
        )
        .unwrap();
        let (code, _, err) = run_captured(&["import", "genxsec", genxsec_in.to_str().unwrap()]);
        assert_eq!(code, 1);
        assert!(err.contains("--sqrt-s"), "{err}");

        let xsdb_no_e = base.join("xsdb_no_e.json");
        fs::write(
            &xsdb_no_e,
            r#"[{"process_name":"TT_test","cross_section":833.9}]"#,
        )
        .unwrap();
        let (code, _, err) = run_captured(&["import", "xsdb", xsdb_no_e.to_str().unwrap()]);
        assert_eq!(code, 1);
        assert!(err.contains("--sqrt-s"), "{err}");

        let susy_no_e = base.join("susy_no_e.json");
        fs::write(
            &susy_no_e,
            r#"{"process_id":"gluino","parameters":[["m_gl"]],"data":{"1000":{"xsec_pb":0.325}}}"#,
        )
        .unwrap();
        let (code, _, err) = run_captured(&["import", "susy-wg", susy_no_e.to_str().unwrap()]);
        assert_eq!(code, 1);
        assert!(err.contains("--sqrt-s"), "{err}");

        // SUSY-WG with embedded energy succeeds without explicit --sqrt-s!
        let susy_with_e = base.join("susy_with_e.json");
        fs::write(
            &susy_with_e,
            r#"{"process_id":"gluino","energy_GeV":13000,"parameters":[["m_gl"]],"data":{"1000":{"xsec_pb":0.325}}}"#,
        )
        .unwrap();
        let (code, susy_toml, _) = run_captured(&[
            "import",
            "susy-wg",
            susy_with_e.to_str().unwrap(),
            "--license",
            "CC0-1.0",
        ]);
        assert_eq!(code, 0);
        assert!(susy_toml.contains("license = \"CC0-1.0\""), "{susy_toml}");
        assert!(susy_toml.contains("sqrt_s_tev = 13.0"), "{susy_toml}");

        // [R-M5] packs --json, lookup --json, lock -o - --canonical
        assert_eq!(run_captured(&["packs", "--json"]).0, 0);
        assert_eq!(
            run_captured(&["packs", "show", "lhc-top@2026.12", "--json"]).0,
            0
        );
        assert_eq!(
            run_captured(&["lookup", "lhc-top:ttbar", "--sqrt-s", "13.6", "--json"]).0,
            0
        );
        assert_eq!(
            run_captured(&[
                "lock",
                manifest1.to_str().unwrap(),
                "-o",
                "-",
                "--canonical",
            ])
            .0,
            0
        );

        // [R-m3] --help accepted after positional args on import/check/audit
        assert_eq!(run_captured(&["check", "foo.csv", "--help"]).0, 0);
        assert_eq!(run_captured(&["audit", "foo.csv", "--help"]).0, 0);
        assert_eq!(run_captured(&["import", "pmg", "foo.txt", "--help"]).0, 0);
        assert_eq!(
            run_captured(&["import", "genxsec", "foo.log", "--help"]).0,
            0
        );
        assert_eq!(run_captured(&["import", "xsdb", "foo.json", "--help"]).0, 0);
        assert_eq!(
            run_captured(&["import", "susy-wg", "foo.json", "--help"]).0,
            0
        );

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
        assert_eq!(
            run_captured(&[
                "lock",
                missing_ov_manifest.to_str().unwrap(),
                "-o",
                base.join("missing_ov.lock.json").to_str().unwrap(),
            ])
            .0,
            1
        );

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
        assert_eq!(
            run_captured(&[
                "lock",
                trav_ov_manifest.to_str().unwrap(),
                "-o",
                base.join("trav_ov.lock.json").to_str().unwrap(),
            ])
            .0,
            1
        );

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
        assert_eq!(
            run_captured(&[
                "lock",
                valid_ov_manifest.to_str().unwrap(),
                "-o",
                base.join("valid_ov.lock.json").to_str().unwrap(),
            ])
            .0,
            0
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn cli_v02_help_validation_table_rounding_explain_sample_and_audit_pack() {
        let base = env::temp_dir().join(format!("hep_xsec_cli_v02_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // Help text exposes v0.2 subcommands and flags.
        let (code, help_out, _) = run_captured(&["--help"]);
        assert_eq!(code, 0);
        assert!(help_out.contains("hep-xsec ledger "));
        assert!(help_out.contains("hep-xsec reweight "));
        assert!(help_out.contains("correctionlib"));
        assert!(help_out.contains("--provenance-appendix"));
        assert!(help_out.contains("--rounding"));

        for sub in ["ledger", "reweight", "export", "table", "audit", "explain"] {
            let (rc, out, _) = run_captured(&[sub, "--help"]);
            assert_eq!(rc, 0, "help failed for {sub}");
            assert!(out.contains("Usage:"), "{sub}: {out}");
        }

        // ledger requires --lock
        let fake_ledger_manifest = base.join("ledger.toml");
        fs::write(&fake_ledger_manifest, "schema = \"xsec-ledger/0\"\n").unwrap();
        let (rc, _, err) = run_captured(&["ledger", fake_ledger_manifest.to_str().unwrap()]);
        assert_eq!(rc, 1);
        assert!(err.contains("--lock"), "{err}");

        // Build a real lockfile for table / explain --sample / reweight schema guard / audit --pack.
        let manifest = base.join("xsec.toml");
        let lockfile = base.join("xsec.lock.json");
        fs::write(
            &manifest,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_2L"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        assert_eq!(
            run_captured(&[
                "lock",
                manifest.to_str().unwrap(),
                "-o",
                lockfile.to_str().unwrap(),
            ])
            .0,
            0
        );

        // explain <lock.json> --sample <name>
        let (rc, exp_flag, _) =
            run_captured(&["explain", lockfile.to_str().unwrap(), "--sample", "TT_2L"]);
        assert_eq!(rc, 0);
        assert!(exp_flag.contains("TT_2L"), "{exp_flag}");

        // table --provenance-appendix --rounding pdg / sigfig + invalid rounding rejected
        let (rc, tex_pdg, _) = run_captured(&[
            "table",
            lockfile.to_str().unwrap(),
            "--format",
            "latex",
            "--rounding",
            "pdg",
            "--provenance-appendix",
        ]);
        assert_eq!(rc, 0);
        assert!(tex_pdg.contains("TT\\_2L"), "{tex_pdg}");

        let (rc, _, err) =
            run_captured(&["table", lockfile.to_str().unwrap(), "--rounding", "bogus"]);
        assert_eq!(rc, 1);
        assert!(err.contains("--rounding"), "{err}");

        // reweight rejects mismatched schemas (xsec-lock/0 vs xsec-ledger/0) cleanly
        let stub_ledger = base.join("stub.ledger.json");
        fs::write(&stub_ledger, r#"{"schema":"xsec-ledger/0"}"#).unwrap();
        let (rc, _, err) = run_captured(&[
            "reweight",
            lockfile.to_str().unwrap(),
            stub_ledger.to_str().unwrap(),
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("mismatched schemas"), "{err}");

        // export --format fig rejects combining file + --process or omitting --sqrt-s
        let (rc, _, err) = run_captured(&[
            "export",
            lockfile.to_str().unwrap(),
            "--format",
            "fig",
            "--process",
            "lhc-higgs-wg:ggf",
            "--sqrt-s",
            "13.6",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("cannot combine"), "{err}");

        let (rc, _, err) =
            run_captured(&["export", "--format", "fig", "--process", "lhc-higgs-wg:ggf"]);
        assert_eq!(rc, 1);
        assert!(err.contains("--sqrt-s"), "{err}");

        // audit accepts --pack and resolves cleanly
        let lock = read_lock_file(&lockfile).unwrap();
        let tt_pb = lock.payload.samples["TT_2L"].xsec_pb.unwrap();
        let csv_path = base.join("audit.csv");
        fs::write(&csv_path, format!("name,xsec_pb\nTT_2L,{tt_pb}\n")).unwrap();
        let (rc, aud_out, _) = run_captured(&[
            "audit",
            csv_path.to_str().unwrap(),
            "--against",
            lockfile.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0);
        assert!(aud_out.contains("MATCH"), "{aud_out}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_custom_pack_ledger_canonical_export_error_and_table_stdout() {
        let base = env::temp_dir().join(format!(
            "hep-xsec-cli-wave3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();

        let custom_pack = base.join("custom.toml");
        fs::write(
            &custom_pack,
            r#"
schema  = "xsec-pack/0"
id      = "cli-custom"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "Custom:2026"

[[process]]
id         = "sig"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "lo", label = "LO" }
source     = "Custom:2026"
origin     = { kind = "transcribed", locator = "Table 1", printed = "10.0 pb" }
unit       = "pb"
value      = 10.0
unc        = { kind = "rel", total_rule = "quadrature", scale = { down = 0.05, up = 0.05, correlation = "custom_scale" } }
"#,
        )
        .unwrap();

        let manifest = base.join("xsec.toml");
        let lockfile = base.join("xsec.lock.json");
        fs::write(
            &manifest,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig"
campaign = "Summer22EE"
process = "cli-custom:sig"
generator = { xsec_pb = 9.8, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();

        let (rc, _, err) = run_captured(&[
            "lock",
            manifest.to_str().unwrap(),
            "--pack",
            custom_pack.to_str().unwrap(),
            "-o",
            lockfile.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");

        let lock = read_lock_file(&lockfile).unwrap();
        let ledger_in = base.join("ledger.toml");
        fs::write(
            &ledger_in,
            format!(
                r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
lumi = 10.0
lumi_unit = "inv_fb"
[[sample]]
name = "Sig"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
                lock.lock_sha256
            ),
        )
        .unwrap();

        // MAJOR-3: exact-node custom-pack lockfile succeeds in `ledger` WITHOUT `--pack`.
        let ledger_out = base.join("ledger.canon.json");
        let (rc_stdout, out_stdout, err_stdout) = run_captured(&[
            "ledger",
            ledger_in.to_str().unwrap(),
            "--lock",
            lockfile.to_str().unwrap(),
            "--canonical",
        ]);
        assert_eq!(rc_stdout, 0, "{err_stdout}");

        let (rc_dash, out_dash, err_dash) = run_captured(&[
            "ledger",
            ledger_in.to_str().unwrap(),
            "--lock",
            lockfile.to_str().unwrap(),
            "--canonical",
            "-o",
            "-",
        ]);
        assert_eq!(rc_dash, 0, "{err_dash}");

        let (rc_file, _, err_file) = run_captured(&[
            "ledger",
            ledger_in.to_str().unwrap(),
            "--lock",
            lockfile.to_str().unwrap(),
            "--canonical",
            "-o",
            ledger_out.to_str().unwrap(),
        ]);
        assert_eq!(rc_file, 0, "{err_file}");
        let file_bytes = fs::read_to_string(&ledger_out).unwrap();

        // MINOR-6a: `--canonical` bytes must match across default stdout, `-o -`, and `-o <file>`.
        assert_eq!(out_stdout, out_dash);
        assert_eq!(out_stdout, file_bytes);
        assert!(!out_stdout.ends_with('\n'));

        // MINOR-6b: `--format fig` without `--process` clarifies `--format fig --process <id>`.
        let (rc_fig, _, err_fig) = run_captured(&[
            "export",
            lockfile.to_str().unwrap(),
            "--format",
            "fig",
            "--sqrt-s",
            "13.6",
        ]);
        assert_eq!(rc_fig, 1);
        assert!(err_fig.contains("--format fig --process <id>"), "{err_fig}");

        // B2: `table` and `explain` refuse missing pinned custom pack unless `--pack` or `--offline` is passed.
        let (rc_tbl_missing, _, err_tbl_missing) =
            run_captured(&["table", lockfile.to_str().unwrap(), "--format", "markdown"]);
        assert_eq!(rc_tbl_missing, 1);
        assert!(
            err_tbl_missing.contains("cli-custom@2026.01") && err_tbl_missing.contains("--offline"),
            "{err_tbl_missing}"
        );
        let (rc_exp_missing, _, err_exp_missing) =
            run_captured(&["explain", lockfile.to_str().unwrap(), "Sig"]);
        assert_eq!(rc_exp_missing, 1);
        assert!(
            err_exp_missing.contains("cli-custom@2026.01") && err_exp_missing.contains("--offline"),
            "{err_exp_missing}"
        );
        let (rc_exp_offline, exp_off_out, err_exp_offline) =
            run_captured(&["explain", lockfile.to_str().unwrap(), "Sig", "--offline"]);
        assert_eq!(rc_exp_offline, 0, "{err_exp_offline}");
        assert!(exp_off_out.contains("Sig"), "{exp_off_out}");

        // MINOR-6c: `table -o -` writes cleanly to stdout (matching lock/ledger/reweight/export).
        let (rc_tbl_plain, tbl_plain, err_tbl_plain) = run_captured(&[
            "table",
            lockfile.to_str().unwrap(),
            "--format",
            "markdown",
            "--offline",
        ]);
        assert_eq!(rc_tbl_plain, 0, "{err_tbl_plain}");
        let (rc_tbl_dash, tbl_dash, err_tbl_dash) = run_captured(&[
            "table",
            lockfile.to_str().unwrap(),
            "--format",
            "markdown",
            "--offline",
            "-o",
            "-",
        ]);
        assert_eq!(rc_tbl_dash, 0, "{err_tbl_dash}");
        assert_eq!(tbl_dash, tbl_plain);
        assert!(tbl_dash.contains("Sig"), "{tbl_dash}");

        // Also succeeds with `--pack` instead of `--offline`.
        let (rc_tbl_pack, tbl_pack, err_tbl_pack) = run_captured(&[
            "table",
            lockfile.to_str().unwrap(),
            "--format",
            "markdown",
            "--pack",
            custom_pack.to_str().unwrap(),
        ]);
        assert_eq!(rc_tbl_pack, 0, "{err_tbl_pack}");
        assert_eq!(tbl_pack, tbl_plain);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn cli_pretag_hardening_b2_b3_m2_m3_m7_m14_and_minors() {
        let base = env::temp_dir().join(format!(
            "hep-xsec-cli-pretag-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();

        let m1 = base.join("v1.toml");
        let m2 = base.join("v2_safe.toml");
        let m3 = base.join("v3_reskim.toml");
        let l1 = base.join("v1.lock.json");
        let l2 = base.join("v2.lock.json");
        let l3 = base.join("v3.lock.json");

        fs::write(
            &m1,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_2L"
dataset = "/TTto2L2Nu/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
[[sample]]
name = "ggF_125"
dataset = "/GluGluH/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        fs::write(
            &m2,
            format!(
                "{}\n[[override]]\nsample = \"TT_2L\"\nset = {{ xsec_pb = 100.0 }}\nreason = \"Calib\"\nsource = \"Bench:2026\"\n",
                fs::read_to_string(&m1).unwrap()
            ),
        )
        .unwrap();
        fs::write(
            &m3,
            fs::read_to_string(&m1)
                .unwrap()
                .replace("/TTto2L2Nu/NANOAODSIM", "/TTto2L2Nu_v2/NANOAODSIM"),
        )
        .unwrap();

        for (m, l) in [(&m1, &l1), (&m2, &l2), (&m3, &l3)] {
            let (rc, _, err) =
                run_captured(&["lock", m.to_str().unwrap(), "-o", l.to_str().unwrap()]);
            assert_eq!(rc, 0, "{err}");
        }

        // Build ledger for ledger csv/json exports and combine-datacard guard.
        let lock1 = read_lock_file(&l1).unwrap();
        let led_in = base.join("ledger.toml");
        let led_out = base.join("ledger.lock.json");
        fs::write(
            &led_in,
            format!(
                r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
lumi = 10.0
lumi_unit = "inv_fb"
[[sample]]
name = "TT_2L"
sum_gen_weights = 100000.0
n_events_raw = 100000
[[sample]]
name = "ggF_125"
sum_gen_weights = 50000.0
n_events_raw = 50000
"#,
                lock1.lock_sha256
            ),
        )
        .unwrap();
        let (rc, _, err) = run_captured(&[
            "ledger",
            led_in.to_str().unwrap(),
            "--lock",
            l1.to_str().unwrap(),
            "-o",
            led_out.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");

        // CLI minor: export <ledger.json> --format csv and --format json
        let (rc, led_csv, err) =
            run_captured(&["export", led_out.to_str().unwrap(), "--format", "csv"]);
        assert_eq!(rc, 0, "{err}");
        assert!(
            led_csv.contains("TT_2L") && led_csv.contains("ggF_125"),
            "{led_csv}"
        );

        let (rc, led_json, err) =
            run_captured(&["export", led_out.to_str().unwrap(), "--format", "json"]);
        assert_eq!(rc, 0, "{err}");
        let led_json_val: serde_json::Value = serde_json::from_str(&led_json).unwrap();
        assert!(led_json_val.is_object());

        // CLI minor: export -o <path> writes trailing newline matching stdout
        let exp_out_file = base.join("lock_export.json");
        let (rc, exp_stdout, err) =
            run_captured(&["export", l1.to_str().unwrap(), "--format", "json"]);
        assert_eq!(rc, 0, "{err}");
        let (rc, _, err) = run_captured(&[
            "export",
            l1.to_str().unwrap(),
            "--format",
            "json",
            "-o",
            exp_out_file.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");
        let exp_file_text = fs::read_to_string(&exp_out_file).unwrap();
        assert!(exp_file_text.ends_with('\n'));
        assert_eq!(exp_file_text, exp_stdout);

        // M7: combine-datacard requires non-empty --signal
        let (rc, _, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine-datacard",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--signal"), "{err}");

        let (rc, _, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine",
            "--datacard",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--signal"), "{err}");

        let (rc, card_out, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine-datacard",
            "--signal",
            "ggF_125",
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(card_out.contains("ggF_125"), "{card_out}");

        // CLI minor: fig options --x-range, --y-range, --ratio-pad accepted for --format fig and rejected for != fig
        let (rc, fig_out, err) = run_captured(&[
            "export",
            "--format",
            "fig",
            "--process",
            "lhc-higgs-wg:ggf",
            "--sqrt-s",
            "13.6",
            "--x-range",
            "120:130",
            "--y-range",
            "10:100",
            "--ratio-pad",
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(serde_json::from_str::<serde_json::Value>(&fig_out).is_ok());

        let (rc, _, err) = run_captured(&[
            "export",
            l1.to_str().unwrap(),
            "--format",
            "json",
            "--x-range",
            "120:130",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--format fig"), "{err}");

        let (rc, _, err) = run_captured(&[
            "export",
            l1.to_str().unwrap(),
            "--format",
            "csv",
            "--ratio-pad",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--format fig"), "{err}");

        let (rc, _, err) = run_captured(&[
            "export",
            l1.to_str().unwrap(),
            "--format",
            "json",
            "--unit",
            "fb",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--format fig"), "{err}");

        // M2/M3: reweight exits 2 when any_must_reskim on text|json unless --report-only; still prints output!
        let (rc, blocked_txt, blocked_err) = run_captured(&[
            "reweight",
            l1.to_str().unwrap(),
            l3.to_str().unwrap(),
            "--format",
            "text",
        ]);
        assert_eq!(rc, 2);
        assert!(blocked_txt.contains("MUST RESKIM"), "{blocked_txt}");
        assert!(blocked_err.contains("--report-only"), "{blocked_err}");

        let (rc, blocked_json, _) = run_captured(&[
            "reweight",
            l1.to_str().unwrap(),
            l3.to_str().unwrap(),
            "--format",
            "json",
        ]);
        assert_eq!(rc, 2);
        let bj: serde_json::Value = serde_json::from_str(&blocked_json).unwrap();
        assert_eq!(bj["payload"]["any_must_reskim"], true);

        let (rc, rep_only_txt, rep_only_err) = run_captured(&[
            "reweight",
            l1.to_str().unwrap(),
            l3.to_str().unwrap(),
            "--format",
            "text",
            "--report-only",
        ]);
        assert_eq!(rc, 0, "{rep_only_err}");
        assert!(rep_only_txt.contains("MUST RESKIM"), "{rep_only_txt}");

        // B3: tampered reweight plan rejected by export & explain
        let rw_path = base.join("safe.reweight.json");
        let (rc, _, err) = run_captured(&[
            "reweight",
            l1.to_str().unwrap(),
            l2.to_str().unwrap(),
            "--format",
            "json",
            "-o",
            rw_path.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");

        let mut rw_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&rw_path).unwrap()).unwrap();
        rw_val["payload"]["entries"]["TT_2L"]["scale_factor"] = serde_json::json!(999.0);
        let tampered_rw = base.join("tampered.reweight.json");
        fs::write(&tampered_rw, serde_json::to_string_pretty(&rw_val).unwrap()).unwrap();

        assert_ne!(
            run_captured(&["export", tampered_rw.to_str().unwrap(), "--format", "csv"]).0,
            0
        );
        assert_ne!(
            run_captured(&[
                "export",
                tampered_rw.to_str().unwrap(),
                "--format",
                "correctionlib",
            ])
            .0,
            0
        );
        assert_ne!(
            run_captured(&["explain", tampered_rw.to_str().unwrap(), "TT_2L"]).0,
            0
        );

        // M14: audit accepts --unc-tol and rejects negative --unc-tol
        let audit_csv = base.join("audit.csv");
        fs::write(
            &audit_csv,
            format!(
                "name,xsec_pb\nTT_2L,{}\nggF_125,{}\n",
                lock1.payload.samples["TT_2L"].xsec_pb.unwrap(),
                lock1.payload.samples["ggF_125"].xsec_pb.unwrap()
            ),
        )
        .unwrap();
        let (rc, _, err) = run_captured(&[
            "audit",
            audit_csv.to_str().unwrap(),
            "--against",
            l1.to_str().unwrap(),
            "--unc-tol",
            "0.05",
        ]);
        assert_eq!(rc, 0, "{err}");

        let (rc, _, _) = run_captured(&[
            "audit",
            audit_csv.to_str().unwrap(),
            "--against",
            l1.to_str().unwrap(),
            "--unc-tol",
            "-0.1",
        ]);
        assert_eq!(rc, 1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_v03_parsers_and_nuisance_only_guard() {
        assert_eq!(parse_match_mode("name").unwrap(), MatchMode::Name);
        assert_eq!(parse_match_mode("dataset").unwrap(), MatchMode::Dataset);
        assert_eq!(parse_match_mode("DATASET").unwrap(), MatchMode::Dataset);
        assert!(parse_match_mode("invalid").is_err());

        assert_eq!(
            parse_nuisance_preset("default").unwrap(),
            NuisancePreset::Default
        );
        assert_eq!(
            parse_nuisance_preset("cms-run3").unwrap(),
            NuisancePreset::CmsRun3
        );
        assert_eq!(
            parse_nuisance_preset("cms_run3").unwrap(),
            NuisancePreset::CmsRun3
        );
        assert_eq!(
            parse_nuisance_preset("lhchwg").unwrap(),
            NuisancePreset::Lhchwg
        );
        assert!(parse_nuisance_preset("unknown").is_err());

        assert_eq!(
            parse_kv_flag("--process-map", "TT_22=ttbar", "SAMPLE=PROC").unwrap(),
            ("TT_22".to_string(), "ttbar".to_string())
        );
        assert!(parse_kv_flag("--process-map", "no_equals", "SAMPLE=PROC").is_err());
        assert!(parse_kv_flag("--process-map", "=rhs", "SAMPLE=PROC").is_err());
        assert!(parse_kv_flag("--process-map", "lhs=", "SAMPLE=PROC").is_err());

        // --nuisance-only does NOT require --signal on combine-datacard.
        let opts_no_sig = CombineOptions::new();
        assert!(validate_datacard_signal_requirement(true, &opts_no_sig).is_err());
        assert!(validate_datacard_signal_requirement(false, &opts_no_sig).is_ok());
        let opts_nuis_only = CombineOptions::new().with_nuisance_only(true);
        assert!(validate_datacard_signal_requirement(true, &opts_nuis_only).is_ok());
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn cli_v03_flags_supersession_scope_mc_stat_and_dual_pack_explain() {
        let base = env::temp_dir().join(format!(
            "hep-xsec-cli-v03-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();

        // 1. Help text covers all v0.3 flags.
        let (rc, top_help, _) = run_captured(&["--help"]);
        assert_eq!(rc, 0);
        for flag in [
            "--era-bins",
            "--process-map",
            "--nuisance-only",
            "--nuisance-preset",
            "--rename-nuisance",
            "--match-by",
            "--old-pack",
            "--new-pack",
            "--mc-stat",
        ] {
            assert!(top_help.contains(flag), "missing {flag} in --help");
        }

        // 2. packs list / packs show / about surface supersession_scope in text & JSON.
        let (rc, list_txt, err) = run_captured(&["packs", "list"]);
        assert_eq!(rc, 0, "{err}");
        assert!(list_txt.contains("scope: processes_only"), "{list_txt}");

        let (rc, list_json, err) = run_captured(&["packs", "list", "--json"]);
        assert_eq!(rc, 0, "{err}");
        let list_val: serde_json::Value = serde_json::from_str(&list_json).unwrap();
        let yr4_item = list_val
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "lhc-higgs-wg" && p["edition"] == "yr4")
            .unwrap();
        assert_eq!(yr4_item["supersession_scope"], "processes_only");
        let top_item = list_val
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "lhc-top" && p["edition"] == "2026.12")
            .unwrap();
        assert!(top_item["supersession_scope"].is_null());

        let (rc, show_txt, err) = run_captured(&["packs", "show", "lhc-higgs-wg@yr4"]);
        assert_eq!(rc, 0, "{err}");
        assert!(show_txt.contains("scope: processes_only"), "{show_txt}");

        let (rc, about_txt, err) = run_captured(&["about"]);
        assert_eq!(rc, 0, "{err}");
        assert!(about_txt.contains("scope: processes_only"), "{about_txt}");

        let (rc, about_json, err) = run_captured(&["about", "--json"]);
        assert_eq!(rc, 0, "{err}");
        let about_val: serde_json::Value = serde_json::from_str(&about_json).unwrap();
        let about_yr4 = about_val["packs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "lhc-higgs-wg" && p["edition"] == "yr4")
            .unwrap();
        assert_eq!(about_yr4["supersession_scope"], "processes_only");

        // 3. Custom packs v1 & v2 for diff --old-pack/--new-pack, reweight --match-by, explain --old-pack/--new-pack.
        let pack_old = base.join("custom_v1.toml");
        let pack_new = base.join("custom_v2.toml");
        let pack_tampered = base.join("custom_v1_tampered.toml");
        fs::write(
            &pack_old,
            r#"
schema  = "xsec-pack/0"
id      = "dual-test"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "Dual:2026"
[[process]]
id         = "sig"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nlo", label = "NLO" }
source     = "Dual:2026"
origin     = { kind = "transcribed", locator = "Table 1", printed = "10.0 pb" }
unit       = "pb"
value      = 10.0
unc        = { kind = "rel", total_rule = "quadrature", scale = { down = 0.04, up = 0.05, correlation = "dual_scale" } }
"#,
        )
        .unwrap();
        fs::write(
            &pack_new,
            r#"
schema  = "xsec-pack/0"
id      = "dual-test"
edition = "2026.02"
license = "CC0-1.0"
[[source]]
key = "Dual:2026"
[[process]]
id         = "sig"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
source     = "Dual:2026"
origin     = { kind = "transcribed", locator = "Table 2", printed = "11.0 pb" }
unit       = "pb"
value      = 11.0
unc        = { kind = "rel", total_rule = "quadrature", scale = { down = 0.03, up = 0.04, correlation = "dual_scale" } }
"#,
        )
        .unwrap();
        fs::write(
            &pack_tampered,
            fs::read_to_string(&pack_old)
                .unwrap()
                .replace("value      = 10.0", "value      = 10.5"),
        )
        .unwrap();

        let m_old = base.join("m_old.toml");
        let m_new = base.join("m_new.toml");
        let lock_old = base.join("old.lock.json");
        let lock_new = base.join("new.lock.json");
        fs::write(
            &m_old,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_22EE"
dataset = "/Sig/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "dual-test@2026.01:sig"
generator = { xsec_pb = 9.9, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        fs::write(
            &m_new,
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_22EE"
dataset = "/Sig/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "dual-test@2026.02:sig"
generator = { xsec_pb = 9.9, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        assert_eq!(
            run_captured(&[
                "lock",
                m_old.to_str().unwrap(),
                "--pack",
                pack_old.to_str().unwrap(),
                "-o",
                lock_old.to_str().unwrap(),
            ])
            .0,
            0
        );
        assert_eq!(
            run_captured(&[
                "lock",
                m_new.to_str().unwrap(),
                "--pack",
                pack_new.to_str().unwrap(),
                "-o",
                lock_new.to_str().unwrap(),
            ])
            .0,
            0
        );

        // diff with --match-by dataset + --old-pack + --new-pack + --no-bundled-packs succeeds
        let (rc, diff_out, err) = run_captured(&[
            "diff",
            lock_old.to_str().unwrap(),
            lock_new.to_str().unwrap(),
            "--match-by",
            "dataset",
            "--old-pack",
            pack_old.to_str().unwrap(),
            "--new-pack",
            pack_new.to_str().unwrap(),
            "--no-bundled-packs",
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(diff_out.contains("Sig_22EE"), "{diff_out}");

        // diff with tampered --old-pack fails pack verification loudly
        let (rc, _, err) = run_captured(&[
            "diff",
            lock_old.to_str().unwrap(),
            lock_new.to_str().unwrap(),
            "--old-pack",
            pack_tampered.to_str().unwrap(),
            "--new-pack",
            pack_new.to_str().unwrap(),
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("digest mismatch"), "{err}");

        // diff rejects invalid --match-by
        let (rc, _, err) = run_captured(&[
            "diff",
            lock_old.to_str().unwrap(),
            lock_new.to_str().unwrap(),
            "--match-by",
            "bogus",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--match-by"), "{err}");

        // reweight with --match-by dataset + --old-pack + --new-pack
        let rw_json = base.join("rw.json");
        let (rc, _, err) = run_captured(&[
            "reweight",
            lock_old.to_str().unwrap(),
            lock_new.to_str().unwrap(),
            "--match-by",
            "dataset",
            "--old-pack",
            pack_old.to_str().unwrap(),
            "--new-pack",
            pack_new.to_str().unwrap(),
            "--format",
            "json",
            "-o",
            rw_json.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");

        // reweight rejects invalid --match-by
        let (rc, _, err) = run_captured(&[
            "reweight",
            lock_old.to_str().unwrap(),
            lock_new.to_str().unwrap(),
            "--match-by",
            "bogus",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--match-by"), "{err}");

        // Verify resolve_reweight_explain_registries builds separate old/new registries
        // cleanly (even before core dual-registry stub is replaced on merge).
        let old_lock_obj = read_lock_file(&lock_old).unwrap();
        let new_lock_obj = read_lock_file(&lock_new).unwrap();
        let (sep_old_reg, sep_new_reg) = resolve_reweight_explain_registries(
            Some(&old_lock_obj),
            Some(&new_lock_obj),
            &[],
            std::slice::from_ref(&pack_old),
            std::slice::from_ref(&pack_new),
            false,
        )
        .unwrap();
        assert!(sep_old_reg
            .as_ref()
            .unwrap()
            .get_pack("dual-test", "2026.01")
            .is_some());
        assert!(sep_old_reg
            .as_ref()
            .unwrap()
            .get_pack("dual-test", "2026.02")
            .is_none());
        assert!(sep_new_reg
            .as_ref()
            .unwrap()
            .get_pack("dual-test", "2026.02")
            .is_some());
        assert!(sep_new_reg
            .as_ref()
            .unwrap()
            .get_pack("dual-test", "2026.01")
            .is_none());

        // Missing --old-pack / --new-pack fails cleanly unless --offline is passed.
        assert!(resolve_reweight_explain_registries(
            Some(&old_lock_obj),
            Some(&new_lock_obj),
            &[],
            &[],
            std::slice::from_ref(&pack_new),
            false,
        )
        .is_err());

        // explain reweight with --old-pack and --new-pack (single & --all; include pack_old on
        // new side too so test passes both on the b732a10 contract stub and after Wave 1 merge)
        let (rc, rw_exp, err) = run_captured(&[
            "explain",
            rw_json.to_str().unwrap(),
            "Sig_22EE",
            "--old-lock",
            lock_old.to_str().unwrap(),
            "--new-lock",
            lock_new.to_str().unwrap(),
            "--old-pack",
            pack_old.to_str().unwrap(),
            "--new-pack",
            pack_old.to_str().unwrap(),
            "--new-pack",
            pack_new.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(rw_exp.contains("check: recomputed"), "{rw_exp}");

        let (rc, rw_exp_all, err) = run_captured(&[
            "explain",
            rw_json.to_str().unwrap(),
            "--all",
            "--old-lock",
            lock_old.to_str().unwrap(),
            "--new-lock",
            lock_new.to_str().unwrap(),
            "--old-pack",
            pack_old.to_str().unwrap(),
            "--new-pack",
            pack_old.to_str().unwrap(),
            "--new-pack",
            pack_new.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(rw_exp_all.contains("check: recomputed"), "{rw_exp_all}");

        // explain rejects --old-pack on a lockfile
        let (rc, _, err) = run_captured(&[
            "explain",
            lock_old.to_str().unwrap(),
            "Sig_22EE",
            "--old-pack",
            pack_old.to_str().unwrap(),
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--old-pack"), "{err}");

        // 4. Ledger with sum_gen_weights_sq -> explain --mc-stat (with & without --lock, single & --all)
        let lo = read_lock_file(&lock_old).unwrap();
        let led_in = base.join("led_mcstat.toml");
        let led_out = base.join("led_mcstat.json");
        fs::write(
            &led_in,
            format!(
                r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22EE]
lumi = 26.67
unit = "inv_fb"
sqrt_s_tev = 13.6

[[sample]]
name = "Sig_22EE"
era = "Summer22EE"
sum_gen_weights = 10000.0
n_events_raw = 10000
sum_gen_weights_sq = 12500.0
"#,
                lo.lock_sha256
            ),
        )
        .unwrap();
        let (rc, _, err) = run_captured(&[
            "ledger",
            led_in.to_str().unwrap(),
            "--lock",
            lock_old.to_str().unwrap(),
            "-o",
            led_out.to_str().unwrap(),
        ]);
        assert_eq!(rc, 0, "{err}");

        // explain --mc-stat without --lock works cleanly
        let (rc, mc_out, err) = run_captured(&[
            "explain",
            led_out.to_str().unwrap(),
            "Sig_22EE",
            "--mc-stat",
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(mc_out.contains("mc_stat_yield"), "{mc_out}");
        assert!(mc_out.contains("check: recomputed"), "{mc_out}");

        // explain --mc-stat with --lock + --pack + --all works cleanly
        let (rc, mc_all, err) = run_captured(&[
            "explain",
            led_out.to_str().unwrap(),
            "--lock",
            lock_old.to_str().unwrap(),
            "--pack",
            pack_old.to_str().unwrap(),
            "--all",
            "--mc-stat",
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(mc_all.contains("mc_stat_yield"), "{mc_all}");

        // explain rejects combining --yield and --mc-stat
        let (rc, _, err) = run_captured(&[
            "explain",
            led_out.to_str().unwrap(),
            "Sig_22EE",
            "--yield",
            "--mc-stat",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--mc-stat"), "{err}");

        // explain rejects --mc-stat on lockfile and reweight plan
        let (rc, _, err) = run_captured(&[
            "explain",
            lock_old.to_str().unwrap(),
            "Sig_22EE",
            "--mc-stat",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--mc-stat"), "{err}");

        let (rc, _, err) = run_captured(&[
            "explain",
            rw_json.to_str().unwrap(),
            "Sig_22EE",
            "--mc-stat",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--mc-stat"), "{err}");

        // 5. export Combine v0.3 flags (accepted on combine / combine-datacard, rejected on json & malformed values)
        let (rc, cb_json, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine",
            "--era-bins",
            "--process-map",
            "Sig_22EE=sig",
            "--nuisance-only",
            "--nuisance-preset",
            "cms-run3",
            "--rename-nuisance",
            "xsec_dual_scale=QCDscale_sig",
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(serde_json::from_str::<serde_json::Value>(&cb_json).is_ok());

        let (rc, cb_card, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine-datacard",
            "--nuisance-preset",
            "cms_run3",
            "--signal",
            "Sig_22EE",
        ]);
        assert_eq!(rc, 0, "{err}");
        assert!(cb_card.contains("lnN"), "{cb_card}");

        let (rc, _, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine",
            "--nuisance-preset",
            "bogus",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--nuisance-preset"), "{err}");

        let (rc, _, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine",
            "--process-map",
            "badformat",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--process-map"), "{err}");

        let (rc, _, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "combine",
            "--rename-nuisance",
            "badformat",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("--rename-nuisance"), "{err}");

        let (rc, _, err) = run_captured(&[
            "export",
            led_out.to_str().unwrap(),
            "--format",
            "json",
            "--era-bins",
        ]);
        assert_eq!(rc, 1);
        assert!(err.contains("combine-only"), "{err}");

        let _ = fs::remove_dir_all(&base);
    }
}
