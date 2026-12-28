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

use serde_json::{json, Value};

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
    susy_wg::embedded_energies_tev, GenXSecReport, ImportMeta, PmgDatabase, SusyWgFormat,
    TableFormat, DEFAULT_IMPORT_LICENSE,
};
use crate::unc::uses_legacy_residual_decomposition;
use crate::{
    build_ledger, build_lock, plan_ledger_reweight_with_options, plan_reweight_with_options,
    AnalysisManifest, ExplainReport, LedgerManifest, LedgerOptions, LintReport, LockFile,
    LockOptions, MatchMode, MatchingScheme, NormLedger, Pack, PackRegistry, ReweightOptions,
    ReweightPlan, SqrtSGeV, TheoryUnc, XsecError, XsecUnit,
};

/// Crate semantic version compiled into this CLI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Optional build commit SHA injected via `HEP_XSEC_GIT_SHA` at compile time (no `build.rs`).
pub const GIT_SHA: &str = match option_env!("HEP_XSEC_GIT_SHA") {
    Some(sha) if !sha.is_empty() => sha,
    _ => "unknown",
};

const LOCK_SCHEMA: &str = "xsec-lock/0";
const LEDGER_SCHEMA: &str = "xsec-ledger/0";
const REWEIGHT_SCHEMA: &str = "xsec-reweight/0";

/// Reasons a command stops early: a closed stdout, a request for help, a bare exit code, or an
/// error message for the user.
#[derive(Debug)]
enum CliError {
    BrokenPipe,
    Help(&'static str),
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
        self.out_fmtln(format_args!("{s}"))
    }

    fn out_fmtln(&mut self, args: Arguments<'_>) -> CliResult {
        writeln!(self.out, "{args}").map_err(map_stdout_err)
    }

    /// Print `text`, adding a final newline only if it lacks one.
    fn out_text(&mut self, text: &str) -> CliResult {
        self.out_str(text)?;
        self.out_str(if text.ends_with('\n') { "" } else { "\n" })
    }

    fn err_fmtln(&mut self, args: Arguments<'_>) {
        let _ = writeln!(self.err, "{args}");
    }
}

fn map_stdout_err(err: io::Error) -> CliError {
    if err.kind() == io::ErrorKind::BrokenPipe {
        CliError::BrokenPipe
    } else {
        CliError::Message(format!("failed writing to stdout: {err}"))
    }
}

/// Cursor over one subcommand's arguments.
///
/// [`Args::next`] yields a flag's name or a positional argument; the caller matches on it and
/// reads the flag's value, given as `--flag value` or `--flag=value`, with the typed accessors.
struct Args<'a> {
    command: &'static str,
    usage: &'static str,
    rest: std::slice::Iter<'a, String>,
    current: &'a str,
}

impl<'a> Args<'a> {
    fn new(command: &'static str, usage: &'static str, args: &'a [String]) -> Self {
        Self {
            command,
            usage,
            rest: args.iter(),
            current: "",
        }
    }

    /// Like [`Args::new`], for commands that print their usage when given no arguments.
    fn required(command: &'static str, usage: &'static str, args: &'a [String]) -> CliResult<Self> {
        if args.is_empty() {
            return Err(CliError::Help(usage));
        }
        Ok(Self::new(command, usage, args))
    }

    /// Advance to the next argument, returning flags without any inline `=value`.
    fn next(&mut self) -> CliResult<Option<&'a str>> {
        let Some(raw) = self.rest.next() else {
            return Ok(None);
        };
        self.current = raw;
        if matches!(self.current, "-h" | "--help") {
            return Err(CliError::Help(self.usage));
        }
        Ok(Some(match raw.split_once('=') {
            Some((name, _)) if raw.starts_with('-') => name,
            _ => raw,
        }))
    }

    /// The value of the current flag.
    fn value(&mut self) -> CliResult<&'a str> {
        if let Some((_, inline)) = self.current.split_once('=') {
            return Ok(inline);
        }
        match self.rest.next() {
            Some(value) => Ok(value),
            None => Err(format!("{} requires a value", self.current).into()),
        }
    }

    fn string(&mut self) -> CliResult<String> {
        self.value().map(str::to_string)
    }

    fn path(&mut self) -> CliResult<PathBuf> {
        self.value().map(PathBuf::from)
    }

    fn number(&mut self) -> CliResult<f64> {
        let flag = self.current.split('=').next().unwrap_or_default();
        let raw = self.value()?;
        raw.parse()
            .map_err(|_| format!("invalid {flag} value '{raw}'").into())
    }

    /// Read a `--param key=value` coordinate into `params`.
    fn param(&mut self, params: &mut BTreeMap<String, f64>) -> CliResult {
        let (key, raw) = self
            .value()?
            .split_once('=')
            .ok_or("--param must be formatted as key=value")?;
        let value = raw
            .parse()
            .map_err(|_| format!("invalid numeric value '{raw}' for --param '{key}'"))?;
        params.insert(key.to_string(), value);
        Ok(())
    }

    /// Accept the current flag as a switch, which takes no value.
    fn switch(&self) -> CliResult<bool> {
        if self.current.contains('=') {
            return Err(self.unknown_option());
        }
        Ok(true)
    }

    /// The current argument as a positional, rejecting unrecognized flags.
    fn positional(&self) -> CliResult<&'a str> {
        if self.current.starts_with('-') {
            return Err(self.unknown_option());
        }
        Ok(self.current)
    }

    /// Store the current argument as the command's only positional path.
    fn sole_path(&self, slot: &mut Option<PathBuf>) -> CliResult {
        let path = self.positional()?;
        if slot.is_some() {
            return Err(unexpected_positional(path));
        }
        *slot = Some(PathBuf::from(path));
        Ok(())
    }

    fn unknown_option(&self) -> CliError {
        format!("unknown option '{}' for '{}'", self.current, self.command).into()
    }
}

fn unexpected_positional(arg: &str) -> CliError {
    format!("unexpected positional argument '{arg}'").into()
}

/// `--pack`, `--old-pack`, `--new-pack`, and `--no-bundled-packs` for two-sided commands.
#[derive(Default)]
struct PackArgs {
    shared: Vec<PathBuf>,
    old: Vec<PathBuf>,
    new: Vec<PathBuf>,
    no_bundled: bool,
}

impl PackArgs {
    fn old_side(&self) -> Vec<PathBuf> {
        [self.shared.as_slice(), &self.old].concat()
    }

    fn new_side(&self) -> Vec<PathBuf> {
        [self.shared.as_slice(), &self.new].concat()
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
    run_cli_os_with_io(args, &mut io::stdout().lock(), &mut io::stderr().lock())
}

fn run_cli_os_with_io<I: IntoIterator<Item = OsString>>(
    args: I,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let utf8_args: std::result::Result<Vec<String>, OsString> = args
        .into_iter()
        .skip(1)
        .map(OsString::into_string)
        .collect();
    match utf8_args {
        Ok(args) => run_cli_args_with_io(&args, out, err),
        Err(bad) => {
            let _ = writeln!(err, "error: non-UTF-8 command-line argument: {bad:?}");
            let _ = err.flush();
            2
        }
    }
}

/// Run the CLI from UTF-8 subcommand arguments (without `argv[0]`, like Python `sys.argv[1:]`).
///
/// Handles `BrokenPipe` (`EPIPE`) on stdout gracefully by exiting `0` without panicking.
pub fn run_cli_args(args: &[String]) -> i32 {
    run_cli_args_with_io(args, &mut io::stdout().lock(), &mut io::stderr().lock())
}

fn run_cli_args_with_io(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut io = CliIo { out, err };
    let result = match dispatch(args, &mut io) {
        Err(CliError::Help(usage)) => io.out_line(usage),
        other => other,
    };
    let flushed = io.out.flush().map_err(map_stdout_err);
    let code = match result.and(flushed) {
        Ok(()) | Err(CliError::BrokenPipe | CliError::Help(_)) => 0,
        Err(CliError::Exit(code)) => code,
        Err(CliError::Message(msg)) => {
            io.err_fmtln(format_args!("error: {msg}"));
            1
        }
    };
    let _ = io.err.flush();
    code
}

fn dispatch(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    let Some((command, rest)) = args.split_first() else {
        return Err(CliError::Help(USAGE));
    };
    match command.as_str() {
        "-h" | "--help" | "help" => Err(CliError::Help(USAGE)),
        "-V" | "--version" => io.out_fmtln(format_args!("hep-xsec {VERSION}")),
        "packs" => cmd_packs(rest, io),
        "lookup" => cmd_lookup(rest, io),
        "explain" => cmd_explain(rest, io),
        "about" => cmd_about(rest, io),
        "lock" => cmd_lock(rest, io),
        "ledger" => cmd_ledger(rest, io),
        "reweight" => cmd_reweight(rest, io),
        "diff" => cmd_diff(rest, io),
        "export" => cmd_export(rest, io),
        "table" => cmd_table(rest, io),
        "import" => cmd_import(rest, io),
        "check" => cmd_check(rest, io),
        "audit" => cmd_audit(rest, io),
        other => Err(XsecError::InvalidAnalysis(format!(
            "unknown subcommand '{other}' (run 'hep-xsec --help' for usage)"
        ))
        .into()),
    }
}

const USAGE: &str = concat!(
    "hep-xsec ",
    env!("CARGO_PKG_VERSION"),
    " — Offline-first particle physics cross-section toolkit

Usage:
  hep-xsec packs [list | show <id[@edition]>] [--pack <path> ...] [--json]
  hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--explain] [--json]
  hep-xsec explain <process|br> [--sqrt-s <TeV>] [--param k=v ...] [--format text|latex|json] [--pack <path> ...]
  hep-xsec explain <lock|ledger|reweight.json> <sample|--sample <name>|--all> [--lock <lock.json>] [--yield | --mc-stat] [--old-lock <old.json>] [--new-lock <new.json>] [--old-pack <path> ...] [--new-pack <path> ...] [--format text|latex|json] [--pack <path> ...] [--offline]
  hep-xsec about [--json] [--pack <path> ...]
  hep-xsec lock [xsec.toml] [-o xsec.lock.json|-] [--pack <path> ...] [--strict] [--explain] [--lint-json] [--canonical]
  hep-xsec ledger <ledger.toml|json> --lock <xsec.lock.json> [--pack <path> ...] [--strict] [--canonical] [-o <ledger.lock.json>|-] [--json-report <lint.json>]
  hep-xsec reweight <old.lock_or_ledger.json> <new.lock_or_ledger.json> [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--match-by name|dataset] [--format text|json|csv|correctionlib] [--allow-partial] [--allow-anchor-change <sample> ...] [--trust-sample-names] [--allow-sumw-change] [--report-only] [-o <path>]
  hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json] [--match-by name|dataset] [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--exit-code]
  hep-xsec export <lock_or_ledger.json> --format json|csv|correctionlib|combine|combine-datacard|fig [--pack <path> ...] [--process <proc> --sqrt-s <TeV> ...] [--x-range <min:max>] [--y-range <min:max>] [--ratio-pad] [--bin-name <ch>] [--signal <name> ...] [--era-bins] [--process-map <SAMPLE=PROC> ...] [--nuisance-only] [--nuisance-preset default|cms-run3|lhchwg] [--rename-nuisance <OLD=NEW> ...] [-o <path>]
  hep-xsec table <xsec.lock.json> --format latex|markdown [--group-by era|process|none] [--units pb|fb|auto] [--rounding sigfig|pdg] [--siunitx] [--longtable] [--provenance-appendix] [--caption <text>] [--bib <refs.bib>] [-o <path>] [--pack <path> ...] [--offline]
  hep-xsec import <pmg|genxsec|xsdb|susy-wg> <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--license <spdx>] [options...]
  hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]
  hep-xsec audit <table.csv|json> --against <xsec.lock.json> [--pack <path> ...] [--format auto|csv|json] [--rel-tol <f64>] [--unc-tol <f64>] [--json]

Options:
  -h, --help      Print help information
  -V, --version   Print version information"
);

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
    let sci = format!("{:.prec$e}", val.abs(), prec = sig_figs.max(1) - 1);
    let Some((mantissa, exp)) = sci
        .split_once('e')
        .and_then(|(mantissa, exp)| Some((mantissa, exp.parse::<i32>().ok()?)))
    else {
        return format!("{val}");
    };
    let sign = if val < 0.0 { "-" } else { "" };
    if !(-3..6).contains(&exp) {
        return format!("{sign}{}e{exp}", trim_decimal_zeros(mantissa));
    }

    let digits = mantissa.replace('.', "");
    let plain = if exp < 0 {
        format!("0.{}{digits}", "0".repeat((-exp - 1) as usize))
    } else {
        let int_digits = exp as usize + 1;
        match digits.split_at_checked(int_digits) {
            Some((whole, fraction)) if !fraction.is_empty() => format!("{whole}.{fraction}"),
            _ => format!("{digits:0<int_digits$}"),
        }
    };
    format!("{sign}{}", trim_decimal_zeros(&plain))
}

/// Drop trailing zeros after a decimal point, and the point itself if nothing follows it.
pub(crate) fn trim_decimal_zeros(s: &str) -> &str {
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
pub fn about_json_value(reg: &PackRegistry) -> Value {
    let pack_json = |pack: &Pack| {
        let sources: Vec<Value> = pack
            .sources
            .values()
            .map(|src| {
                json!({
                    "key": src.key,
                    "kind": src.kind.map(|kind| kind.as_str()),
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
        json!({
            "id": pack.id,
            "edition": pack.edition,
            "ref": format!("{}@{}", pack.id, pack.edition),
            "license": pack.license,
            "content_sha256": pack.content_sha256,
            "superseded_by": pack.superseded_by,
            "supersession_scope": supersession_scope_label(pack),
            "process_count": pack.processes.len(),
            "br_count": pack.branching_ratios.len(),
            "sources": sources,
        })
    };

    json!({
        "version": VERSION,
        "git_sha": GIT_SHA,
        "code_license": env!("CARGO_PKG_LICENSE"),
        "repository": env!("CARGO_PKG_REPOSITORY"),
        "features": enabled_features(),
        "packs": reg.mounted_packs().map(pack_json).collect::<Vec<_>>(),
        "citation": {
            "tool": format!("hep-xsec v{VERSION} ({})", env!("CARGO_PKG_REPOSITORY")),
            "note": "Always cite the underlying primary physics papers listed per pack; run `hep-xsec table <lock.json> --bib refs.bib` to export BibTeX entries.",
        },
    })
}

/// How far the pack's supersession reaches, for packs that are superseded at all.
fn supersession_scope_label(pack: &Pack) -> Option<&'static str> {
    pack.superseded_by
        .as_ref()
        .map(|_| pack.supersession_scope.as_str())
}

/// One-line pack description: reference, license, entry counts, and supersession.
fn pack_headline(pack: &Pack) -> String {
    let superseded = pack
        .superseded_by
        .as_deref()
        .map(|by| {
            let scope = pack.supersession_scope.as_str();
            format!(" (superseded by {by}; scope: {scope})")
        })
        .unwrap_or_default();
    format!(
        "{}@{}  [{}]  ({} processes, {} BRs){superseded}",
        pack.id,
        pack.edition,
        pack.license,
        pack.processes.len(),
        pack.branching_ratios.len()
    )
}

// ============================================================================
// Subcommand: about
// ============================================================================

fn cmd_about(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec about [--json] [--pack <path.toml|json> ...]";
    let mut args = Args::new("about", USAGE, args);
    let mut pack_paths = Vec::new();
    let mut as_json = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--pack" => pack_paths.push(args.path()?),
            "--json" => as_json = args.switch()?,
            _ => return Err(unexpected_positional(args.positional()?)),
        }
    }

    let reg = build_registry(&pack_paths)?;
    if as_json {
        return io.out_line(&serde_json::to_string_pretty(&about_json_value(&reg))?);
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
    io.out_fmtln(format_args!(
        "\nMounted packs ({}):",
        reg.mounted_packs().count()
    ))?;
    for pack in reg.mounted_packs() {
        io.out_fmtln(format_args!("  - {}", pack_headline(pack)))?;
        io.out_fmtln(format_args!("      sha256: {}", pack.content_sha256))?;
        if !pack.sources.is_empty() {
            let refs: Vec<String> = pack.sources.values().map(|src| src.citation()).collect();
            io.out_fmtln(format_args!("      citations: {}", refs.join("; ")))?;
        }
    }
    io.out_fmtln(format_args!(
        "\nCitation:\n  Tool:    hep-xsec v{VERSION} ({})",
        env!("CARGO_PKG_REPOSITORY")
    ))?;
    io.out_line("  Physics: Always cite the underlying primary papers listed per pack (run `hep-xsec table <lock.json> --bib refs.bib`).")
}

// ============================================================================
// Subcommand: explain
// ============================================================================

const EXPLAIN_USAGE: &str = "Usage:
  hep-xsec explain <pack:slug|pack@edition:slug> --sqrt-s <TeV> [--param k=v ...] [--format text|latex|json] [--pack <path> ...]
  hep-xsec explain <pack:br_id|pack@edition:br_id> [--param k=v ...] [--format text|latex|json] [--pack <path> ...]
  hep-xsec explain <lock.json> <sample|--sample <name>|--all> [--format text|latex|json] [--pack <path> ...] [--offline]
  hep-xsec explain <ledger.json> [--lock <lock.json>] <sample|--sample <name>|--all> [--yield | --mc-stat] [--format text|latex|json] [--pack <path> ...] [--offline]
  hep-xsec explain <reweight.json> <sample|--sample <name>|--all> [--old-lock <old.json>] [--new-lock <new.json>] [--old-pack <path> ...] [--new-pack <path> ...] [--format text|latex|json] [--pack <path> ...] [--offline]";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ExplainFormat {
    #[default]
    Text,
    Latex,
    Json,
}

/// Parsed `explain` options; which of them apply depends on the kind of target.
#[derive(Default)]
struct ExplainArgs {
    format: ExplainFormat,
    packs: PackArgs,
    sample: Option<String>,
    all: bool,
    offline: bool,
    lock: Option<PathBuf>,
    explain_yield: bool,
    explain_mc_stat: bool,
    old_lock: Option<PathBuf>,
    new_lock: Option<PathBuf>,
}

impl ExplainArgs {
    fn has_ledger_flags(&self) -> bool {
        self.lock.is_some() || self.explain_yield || self.explain_mc_stat
    }

    fn has_reweight_flags(&self) -> bool {
        self.old_lock.is_some()
            || self.new_lock.is_some()
            || !self.packs.old.is_empty()
            || !self.packs.new.is_empty()
    }

    fn reject_ledger_flags(&self) -> CliResult {
        if self.has_ledger_flags() {
            return Err("--lock, --yield, and --mc-stat are only valid when explaining a normalization ledger".into());
        }
        Ok(())
    }

    fn reject_reweight_flags(&self) -> CliResult {
        if self.has_reweight_flags() {
            return Err("--old-lock, --new-lock, --old-pack, and --new-pack are only valid when explaining a reweight plan".into());
        }
        Ok(())
    }

    /// Explain the requested sample, or every one of `names` under `--all`.
    ///
    /// `digests` identify the explained file in the `--all --format json` document.
    fn render<'n>(
        &self,
        names: impl Iterator<Item = &'n String>,
        digests: &[(&str, &str)],
        target: &str,
        explain: impl Fn(&str) -> CliResult<ExplainReport>,
        io: &mut CliIo<'_>,
    ) -> CliResult {
        if self.all {
            let reports: Vec<ExplainReport> =
                names.map(|name| explain(name)).collect::<CliResult<_>>()?;
            render_multi_explain(digests, &reports, self.format, io)
        } else if let Some(name) = &self.sample {
            render_single_explain(&explain(name)?, self.format, io)
        } else {
            Err(format!("{target} requires either <sample>, --sample <name>, or --all").into())
        }
    }
}

fn cmd_explain(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    let mut args = Args::required("explain", EXPLAIN_USAGE, args)?;
    let mut positionals: Vec<&str> = Vec::new();
    let mut sqrt_s_tev = None;
    let mut params = BTreeMap::new();
    let mut opts = ExplainArgs::default();
    while let Some(arg) = args.next()? {
        match arg {
            "--sqrt-s" => sqrt_s_tev = Some(args.number()?),
            "--param" => args.param(&mut params)?,
            "--format" | "-f" => {
                opts.format = match args.value()? {
                    "text" => ExplainFormat::Text,
                    "latex" | "tex" => ExplainFormat::Latex,
                    "json" => ExplainFormat::Json,
                    other => {
                        return Err(format!(
                            "invalid explain format '{other}' (expected text, latex, or json)"
                        )
                        .into())
                    }
                }
            }
            "--pack" => opts.packs.shared.push(args.path()?),
            "--old-pack" => opts.packs.old.push(args.path()?),
            "--new-pack" => opts.packs.new.push(args.path()?),
            "--sample" => opts.sample = Some(args.string()?),
            "--lock" => opts.lock = Some(args.path()?),
            "--old-lock" => opts.old_lock = Some(args.path()?),
            "--new-lock" => opts.new_lock = Some(args.path()?),
            "--yield" => opts.explain_yield = args.switch()?,
            "--mc-stat" => opts.explain_mc_stat = args.switch()?,
            "--all" => opts.all = args.switch()?,
            "--offline" => opts.offline = args.switch()?,
            _ => positionals.push(args.positional()?),
        }
    }

    let (target, positional_sample) = match positionals[..] {
        [] => {
            return Err("usage: hep-xsec explain <target> [--sqrt-s <TeV>] | <lock|ledger|reweight.json> <sample|--sample <name>|--all>".into())
        }
        [target] => (target, None),
        [target, sample] => (target, Some(sample)),
        [_, _, extra, ..] => return Err(unexpected_positional(extra)),
    };

    let is_file_target = positional_sample.is_some()
        || opts.all
        || opts.sample.is_some()
        || opts.has_ledger_flags()
        || opts.has_reweight_flags()
        || Path::new(target).is_file()
        || (!target.contains(':') && target.to_ascii_lowercase().ends_with(".json"));

    if !is_file_target {
        if opts.offline {
            return Err(
                "--offline is only valid when explaining a lockfile, ledger, or reweight plan"
                    .into(),
            );
        }
        let reg = build_registry(&opts.packs.shared)?;
        let report = match sqrt_s_tev {
            Some(tev) => reg.explain_process(target, SqrtSGeV::from_tev(tev)?, &params)?,
            None => reg.explain_br(target, &params).map_err(|err| match err {
                XsecError::UnknownBranchingRatio { .. } => CliError::from(format!(
                    "missing required --sqrt-s <TeV> to explain process '{target}' (not found as a branching ratio)"
                )),
                other => other.into(),
            })?,
        };
        return render_single_explain(&report, opts.format, io);
    }

    if sqrt_s_tev.is_some() || !params.is_empty() {
        return Err(
            "--sqrt-s and --param are not valid when explaining a lockfile, ledger, or reweight plan"
                .into(),
        );
    }
    if positional_sample.is_some() && opts.sample.is_some() {
        return Err("cannot specify both positional <sample> and --sample for 'explain'".into());
    }
    opts.sample = positional_sample.map(str::to_string).or(opts.sample);
    if opts.all && opts.sample.is_some() {
        return Err("cannot combine --all with an explicit sample name for 'explain'".into());
    }

    let raw = read_text(Path::new(target))?;
    match peek_json_schema(&raw).as_deref() {
        Some(LEDGER_SCHEMA) => explain_ledger(target, &raw, &opts, io),
        Some(REWEIGHT_SCHEMA) => explain_reweight(target, &raw, &opts, io),
        _ => explain_lock(target, &raw, &opts, io),
    }
}

fn explain_ledger(path: &str, raw: &str, opts: &ExplainArgs, io: &mut CliIo<'_>) -> CliResult {
    opts.reject_reweight_flags()?;
    if opts.explain_yield && opts.explain_mc_stat {
        return Err("cannot combine --yield and --mc-stat for 'explain'".into());
    }
    let ledger = NormLedger::from_json_str(raw)?;
    let lock = opts.lock.as_deref().map(read_lock_file).transpose()?;
    if lock.is_none() && !opts.explain_mc_stat {
        return Err(
            "missing required --lock <xsec.lock.json> when explaining a normalization ledger"
                .into(),
        );
    }
    let reg = match &lock {
        Some(lock) => resolve_lock_explain_registry(lock, &opts.packs.shared, opts.offline)?,
        None => None,
    };
    let lock_sha256 = lock
        .as_ref()
        .map_or(&ledger.payload.lock_sha256, |lock| &lock.lock_sha256);
    opts.render(
        ledger.payload.samples.keys(),
        &[
            ("ledger_sha256", &ledger.ledger_sha256),
            ("lock_sha256", lock_sha256),
        ],
        &format!("ledger '{path}'"),
        |name| {
            Ok(match &lock {
                Some(lock) if opts.explain_yield => {
                    ledger.explain_yield(name, lock, reg.as_ref())?
                }
                Some(lock) if !opts.explain_mc_stat => {
                    ledger.explain_sample(name, lock, reg.as_ref())?
                }
                lock => ledger.explain_mc_stat(name, lock.as_ref(), reg.as_ref())?,
            })
        },
        io,
    )
}

fn explain_reweight(path: &str, raw: &str, opts: &ExplainArgs, io: &mut CliIo<'_>) -> CliResult {
    opts.reject_ledger_flags()?;
    let plan = ReweightPlan::from_json_str(raw)?;
    let old_lock = opts.old_lock.as_deref().map(read_lock_file).transpose()?;
    let new_lock = opts.new_lock.as_deref().map(read_lock_file).transpose()?;
    let (old_reg, new_reg) = resolve_reweight_explain_registries(
        old_lock.as_ref(),
        new_lock.as_ref(),
        &opts.packs.shared,
        &opts.packs.old,
        &opts.packs.new,
        opts.offline,
    )?;
    opts.render(
        plan.payload.entries.keys(),
        &[
            ("plan_sha256", &plan.plan_sha256),
            ("old_sha256", &plan.payload.old_sha256),
            ("new_sha256", &plan.payload.new_sha256),
        ],
        &format!("reweight plan '{path}'"),
        |name| {
            Ok(plan.explain_sample_with_registries(
                name,
                old_lock.as_ref(),
                new_lock.as_ref(),
                old_reg.as_ref(),
                new_reg.as_ref(),
            )?)
        },
        io,
    )
}

fn explain_lock(path: &str, raw: &str, opts: &ExplainArgs, io: &mut CliIo<'_>) -> CliResult {
    opts.reject_ledger_flags()?;
    opts.reject_reweight_flags()?;
    if !opts.all && opts.sample.is_none() {
        return Err(format!(
            "lockfile '{path}' requires either <sample> or --all (usage: hep-xsec explain <lock.json> <sample> | --all)"
        )
        .into());
    }
    let lock = LockFile::from_json_str(raw)?;
    let reg = resolve_lock_explain_registry(&lock, &opts.packs.shared, opts.offline)?;
    let samples = &lock.payload.samples;
    opts.render(
        samples.keys(),
        &[("lock_sha256", &lock.lock_sha256)],
        &format!("lockfile '{path}'"),
        |name| {
            let sample = samples
                .get(name)
                .ok_or_else(|| format!("sample '{name}' not found in lockfile '{path}'"))?;
            Ok(sample.explain(&lock, reg.as_ref())?)
        },
        io,
    )
}

/// Fail on the first pack pinned by `lock` that `reg` does not mount.
fn require_pinned_packs(lock: &LockFile, reg: &PackRegistry, pack_flags: &str) -> CliResult {
    for pack_ed in lock.payload.packs.keys() {
        let mounted = pack_ed
            .split_once('@')
            .is_some_and(|(id, ed)| reg.get_pack(id, ed).is_some());
        if !mounted {
            return Err(format!(
                "pinned pack '{pack_ed}' is not mounted; pass {pack_flags} <path> or explicit --offline for lock-only mode"
            )
            .into());
        }
    }
    Ok(())
}

fn resolve_reweight_explain_registries(
    old_lock: Option<&LockFile>,
    new_lock: Option<&LockFile>,
    shared_packs: &[PathBuf],
    old_packs: &[PathBuf],
    new_packs: &[PathBuf],
    offline: bool,
) -> CliResult<(Option<PackRegistry>, Option<PackRegistry>)> {
    let resolve_side = |lock: Option<&LockFile>, side_packs: &[PathBuf], pack_flags: &str| {
        let packs = [shared_packs, side_packs].concat();
        if offline || (lock.is_none() && packs.is_empty()) {
            return Ok(None);
        }
        let reg = build_registry(&packs)?;
        if let Some(lock) = lock {
            require_pinned_packs(lock, &reg, pack_flags)?;
        }
        Ok::<_, CliError>(Some(reg))
    };
    Ok((
        resolve_side(old_lock, old_packs, "--old-pack/--pack")?,
        resolve_side(new_lock, new_packs, "--new-pack/--pack")?,
    ))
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
    require_pinned_packs(lock, &reg, "--pack")?;
    Ok(Some(reg))
}

fn render_single_explain(
    report: &ExplainReport,
    fmt: ExplainFormat,
    io: &mut CliIo<'_>,
) -> CliResult {
    match fmt {
        ExplainFormat::Text => io.out_text(&report.render_text())?,
        ExplainFormat::Latex => io.out_text(&report.render_latex())?,
        ExplainFormat::Json => io.out_line(&report.render_json()?)?,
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
    digests: &[(&str, &str)],
    reports: &[ExplainReport],
    fmt: ExplainFormat,
    io: &mut CliIo<'_>,
) -> CliResult {
    if fmt == ExplainFormat::Json {
        let mut doc = json!({ "schema": "xsec-explain/unstable" });
        for &(key, digest) in digests {
            doc[key] = digest.into();
        }
        doc["reports"] = serde_json::to_value(reports)?;
        io.out_line(&serde_json::to_string_pretty(&doc)?)?;
    } else {
        for (idx, report) in reports.iter().enumerate() {
            if idx > 0 {
                io.out_line("")?;
            }
            io.out_text(&match fmt {
                ExplainFormat::Latex => report.render_latex(),
                _ => report.render_text(),
            })?;
        }
    }
    let drifted: Vec<&str> = reports
        .iter()
        .filter(|r| !r.check_exact)
        .map(|r| r.title.as_str())
        .collect();
    if !drifted.is_empty() {
        io.err_fmtln(format_args!(
            "error: explain verification DRIFT detected for {} item(s): {drifted:?}",
            drifted.len()
        ));
        return Err(CliError::Exit(1));
    }
    Ok(())
}

/// Warn about samples whose uncertainties predate per-component correlation tracking.
fn warn_legacy_residual<'a>(
    samples: impl Iterator<Item = (&'a str, Option<&'a str>, Option<&'a TheoryUnc>)>,
    io: &mut CliIo<'_>,
) {
    let affected: Vec<&str> = samples
        .filter(|(_, process, unc)| {
            unc.is_some_and(|unc| uses_legacy_residual_decomposition(*process, unc))
        })
        .map(|(name, ..)| name)
        .collect();
    if !affected.is_empty() {
        io.err_fmtln(format_args!(
            "warning: sample(s) [{}] use legacy v0.1.0 residual uncertainty decomposition (BR/scale nuisances may be decorrelated); re-lock with hep-xsec >= 0.2.0 to restore full per-component correlations",
            affected.join(", ")
        ));
    }
}

fn warn_legacy_residual_lock(lock: &LockFile, io: &mut CliIo<'_>) {
    let samples = lock.payload.samples.values();
    warn_legacy_residual(
        samples.map(|s| (s.name.as_str(), s.process.as_deref(), s.unc.as_ref())),
        io,
    );
}

fn warn_legacy_residual_ledger(ledger: &NormLedger, io: &mut CliIo<'_>) {
    let samples = ledger.payload.samples.values();
    warn_legacy_residual(
        samples.map(|s| (s.name.as_str(), s.process.as_deref(), s.unc.as_ref())),
        io,
    );
}

// ============================================================================
// Subcommand: packs
// ============================================================================

fn cmd_packs(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage:
  hep-xsec packs [list] [--pack <path.toml|json> ...] [--json]
  hep-xsec packs show <id[@edition]> [--pack <path.toml|json> ...] [--json]";
    let (command, rest) = match args.first().map(String::as_str) {
        Some("list") => ("packs list", &args[1..]),
        Some("show") => ("packs show", &args[1..]),
        Some(other) if !other.starts_with('-') => {
            return Err(
                format!("unknown 'packs' action '{other}' (expected 'list' or 'show')").into(),
            )
        }
        _ => ("packs list", args),
    };
    let show = command == "packs show";

    let mut args = Args::new(command, USAGE, rest);
    let mut pack_paths = Vec::new();
    let mut target = None;
    let mut as_json = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--pack" => pack_paths.push(args.path()?),
            "--json" => as_json = args.switch()?,
            _ => {
                let query = args.positional()?;
                if !show || target.is_some() {
                    return Err(unexpected_positional(query));
                }
                target = Some(query);
            }
        }
    }

    let reg = build_registry(&pack_paths)?;
    let packs: Vec<&Pack> = if show {
        let query = target.ok_or("usage: hep-xsec packs show <id[@edition]>")?;
        let (id, edition) = match query.split_once('@') {
            Some((id, edition)) => (id, Some(edition)),
            None => (query, None),
        };
        let matches: Vec<&Pack> = reg
            .mounted_packs()
            .filter(|p| p.id == id && edition.is_none_or(|ed| p.edition == ed))
            .collect();
        if matches.is_empty() {
            return Err(format!("no mounted pack matching '{query}'").into());
        }
        matches
    } else {
        reg.mounted_packs().collect()
    };

    if as_json {
        let items: Vec<Value> = packs.into_iter().map(pack_summary_json).collect();
        return io.out_line(&serde_json::to_string_pretty(&items)?);
    }
    for (idx, pack) in packs.into_iter().enumerate() {
        if !show {
            io.out_line(&pack_headline(pack))?;
            continue;
        }
        if idx > 0 {
            io.out_line("")?;
        }
        print_pack_details(pack, io)?;
    }
    Ok(())
}

fn pack_summary_json(pack: &Pack) -> Value {
    let process_ids: BTreeSet<String> = pack.processes.iter().map(|p| p.id.to_string()).collect();
    let br_ids: BTreeSet<String> = pack
        .branching_ratios
        .iter()
        .map(|b| b.id.to_string())
        .collect();
    json!({
        "id": pack.id,
        "edition": pack.edition,
        "license": pack.license,
        "content_sha256": pack.content_sha256,
        "superseded_by": pack.superseded_by,
        "supersession_scope": supersession_scope_label(pack),
        "process_count": pack.processes.len(),
        "br_count": pack.branching_ratios.len(),
        "process_ids": process_ids,
        "br_ids": br_ids,
    })
}

fn print_pack_details(pack: &Pack, io: &mut CliIo<'_>) -> CliResult {
    io.out_fmtln(format_args!("Pack:      {}@{}", pack.id, pack.edition))?;
    io.out_fmtln(format_args!("Schema:    {}", pack.schema))?;
    io.out_fmtln(format_args!("License:   {}", pack.license))?;
    io.out_fmtln(format_args!("SHA-256:   {}", pack.content_sha256))?;
    if let Some(sup) = &pack.superseded_by {
        io.out_fmtln(format_args!(
            "Status:    superseded by {sup} (scope: {})",
            pack.supersession_scope.as_str()
        ))?;
    }
    io.out_fmtln(format_args!("Sources ({}):", pack.sources.len()))?;
    for src in pack.sources.values() {
        let mut meta = src.id_tags();
        meta.extend(src.url.clone().or_else(|| src.see_also.clone()));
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
            "  - {}  ({} TeV, {}, {axes_str}, source={}){alias_str}",
            proc.id,
            proc.sqrt_s.tev(),
            proc.order.label,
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
// Subcommand: lookup
// ============================================================================

fn cmd_lookup(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...] [--pack <path> ...] [--explain] [--json]";
    let mut args = Args::required("lookup", USAGE, args)?;
    let mut process = None;
    let mut sqrt_s_tev = None;
    let mut params = BTreeMap::new();
    let mut pack_paths = Vec::new();
    let mut as_json = false;
    let mut explain = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--sqrt-s" => sqrt_s_tev = Some(args.number()?),
            "--param" => args.param(&mut params)?,
            "--pack" => pack_paths.push(args.path()?),
            "--json" => as_json = args.switch()?,
            "--explain" => explain = args.switch()?,
            _ => {
                let query = args.positional()?;
                if process.is_some() {
                    return Err(format!("unexpected argument '{query}'").into());
                }
                process = Some(query);
            }
        }
    }

    let query =
        process.ok_or("usage: hep-xsec lookup <process> --sqrt-s <TeV> [--param k=v ...]")?;
    let sqrt_s = SqrtSGeV::from_tev(sqrt_s_tev.ok_or("missing required --sqrt-s <TeV>")?)?;
    let reg = build_registry(&pack_paths)?;

    if explain && !as_json {
        let report = reg.explain_process(query, sqrt_s, &params)?;
        return io.out_text(&report.render_text());
    }

    let found = reg.lookup(query, sqrt_s, &params)?;
    if !found.auto_resolved_from.is_empty() {
        let pinned = format!(
            "{}@{}:{}",
            found.pack.id, found.pack.edition, found.process.id.slug
        );
        io.err_fmtln(format_args!(
            "[INFO] XS025 (EDITION_AUTO_RESOLVED): unpinned query '{query}' auto-resolved to {pinned} (filtered superseded edition(s): {}); pin '{pinned}' to silence this notice",
            found.auto_resolved_from.join(", ")
        ));
    }
    let process = &found.process;
    let eval = &found.eval;
    let total = eval.unc.total()?;

    if as_json {
        let mut doc = json!({
            "process": process.id.to_string(),
            "edition": process.edition,
            "sqrt_s_tev": process.sqrt_s.tev(),
            "pb": eval.xsec.pb(),
            "fb": eval.xsec.fb(),
            "nb": eval.xsec.nb(),
            "mb": eval.xsec.mb(),
            "unc_down_rel": total.down,
            "unc_up_rel": total.up,
            "total_rule": eval.unc.total_rule.as_str(),
            "order_label": process.order.label,
            "exact_node": eval.exact_node,
            "interp_err_pb": eval.interp_err_pb,
            "source": process.source,
            "refs": [process.source],
        });
        if explain {
            let report = reg.explain_process(query, sqrt_s, &params)?;
            doc["provenance"] = serde_json::to_value(&report)?;
        }
        return io.out_line(&serde_json::to_string_pretty(&doc)?);
    }

    io.out_fmtln(format_args!(
        "{}@{} ({} TeV): {} pb ({} fb)  +{:.2}% / -{:.2}%  [{}]",
        process.id,
        process.edition,
        process.sqrt_s.tev(),
        format_sig_figs(eval.xsec.pb(), 6),
        format_sig_figs(eval.xsec.fb(), 6),
        total.up * 100.0,
        total.down * 100.0,
        process.order.label
    ))?;
    if !eval.exact_node {
        match eval.interp_err_pb {
            Some(err_pb) => io.out_fmtln(format_args!(
                "  interpolated (est. |PCHIP - linear| = {err_pb:.3e} pb)"
            ))?,
            None => io.out_line("  interpolated (off-node)")?,
        }
    }
    if !eval.unc.components.is_empty() {
        let parts: Vec<String> = eval
            .unc
            .components
            .iter()
            .map(|(k, c)| format!("{k}=+{:.2}%/-{:.2}%", c.up * 100.0, c.down * 100.0))
            .collect();
        io.out_fmtln(format_args!(
            "  components ({:?}): {}",
            eval.unc.total_rule,
            parts.join(", ")
        ))?;
    }
    io.out_fmtln(format_args!("  source: {}", process.source))
}

// ============================================================================
// Subcommand: lock
// ============================================================================

fn cmd_lock(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec lock [xsec.toml] [-o xsec.lock.json|-] [--pack <path> ...] [--strict] [--explain] [--lint-json] [--canonical]";
    let mut args = Args::new("lock", USAGE, args);
    let mut input_path = None;
    let mut output_path = PathBuf::from("xsec.lock.json");
    let mut pack_paths = Vec::new();
    let mut strict = false;
    let mut explain = false;
    let mut lint_json = false;
    let mut canonical = false;
    while let Some(arg) = args.next()? {
        match arg {
            "-o" | "--output" => output_path = args.path()?,
            "--pack" => pack_paths.push(args.path()?),
            "--strict" => strict = args.switch()?,
            "--explain" => explain = args.switch()?,
            "--lint-json" => lint_json = args.switch()?,
            "--canonical" => canonical = args.switch()?,
            _ => args.sole_path(&mut input_path)?,
        }
    }

    let manifest_path = input_path.unwrap_or_else(|| PathBuf::from("xsec.toml"));
    let manifest = AnalysisManifest::from_toml_str(&read_text(&manifest_path)?)?;

    // Mount all local overlay pack files declared in `manifest.overlays`, rejecting path traversal
    // and failing loudly if any declared overlay is missing.
    let manifest_dir = parent_dir(&manifest_path);
    let mut all_pack_paths = Vec::new();
    for overlay in &manifest.overlays {
        validate_relative_subpath(overlay, &manifest_path, "overlay")?;
        let candidate = manifest_dir.join(overlay);
        if !candidate.is_file() {
            return Err(format!(
                "manifest '{}' declares overlay '{overlay}', which does not exist at '{}'",
                manifest_path.display(),
                candidate.display()
            )
            .into());
        }
        all_pack_paths.push(candidate);
    }
    all_pack_paths.extend(pack_paths);

    let reg = build_registry(&all_pack_paths)?;
    let result = build_lock(&manifest, &reg, LockOptions::new().with_strict(strict))?;
    let to_stdout = output_path.as_os_str() == "-";

    if lint_json {
        let report = result.lint_report.to_json_pretty()?;
        if to_stdout {
            io.err_fmtln(format_args!("{report}"));
        } else {
            io.out_line(&report)?;
        }
    } else {
        print_lint_report(&result.lint_report, io);
    }

    let denied = result.lint_report.denied_count();
    if explain {
        let explanation = format_lock_explain(&result.lock, &reg, denied > 0)?;
        if lint_json || to_stdout {
            let _ = io.err.write_all(explanation.as_bytes());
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
        with_final_newline(result.lock.to_pretty_json()?)
    };
    if to_stdout {
        return io.out_str(&lock_json);
    }
    write_output_file(&output_path, &lock_json)?;
    let msg = format!(
        "Wrote {} ({} samples, sha256={:.8})",
        output_path.display(),
        result.lock.payload.samples.len(),
        result.lock.lock_sha256
    );
    if lint_json {
        io.err_fmtln(format_args!("{msg}"));
        return Ok(());
    }
    io.out_line(&msg)
}

fn format_lock_explain(
    lock: &LockFile,
    reg: &PackRegistry,
    allow_explain_errors: bool,
) -> CliResult<String> {
    let mut parts = Vec::with_capacity(lock.payload.samples.len());
    for sample in lock.payload.samples.values() {
        parts.push(match sample.explain(lock, Some(reg)) {
            Ok(report) => report.render_text(),
            Err(err) if allow_explain_errors => {
                format!("{} (explain unavailable: {err})\n", sample.name)
            }
            Err(err) => return Err(err.into()),
        });
    }
    Ok(parts.join("\n"))
}

fn print_lint_report(report: &LintReport, io: &mut CliIo<'_>) {
    for diag in &report.diagnostics {
        let sample_tag = diag
            .sample
            .as_deref()
            .map(|s| format!(" [{s}]"))
            .unwrap_or_default();
        io.err_fmtln(format_args!(
            "[{}] {} ({}){sample_tag}: {}",
            diag.level.as_str().to_ascii_uppercase(),
            diag.code,
            diag.rule,
            diag.message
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
// Subcommand: ledger
// ============================================================================

fn cmd_ledger(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec ledger <ledger.toml|json> --lock <xsec.lock.json> [--pack <path> ...] [--strict] [--canonical] [-o <ledger.lock.json>|-] [--json-report <lint.json>]";
    let mut args = Args::required("ledger", USAGE, args)?;
    let mut manifest_path = None;
    let mut lock_path = None;
    let mut output_path = None;
    let mut json_report_path = None;
    let mut pack_paths = Vec::new();
    let mut strict = false;
    let mut canonical = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--lock" => lock_path = Some(args.path()?),
            "-o" | "--output" => output_path = Some(args.path()?),
            "--json-report" => json_report_path = Some(args.path()?),
            "--pack" => pack_paths.push(args.path()?),
            "--strict" => strict = args.switch()?,
            "--canonical" => canonical = args.switch()?,
            _ => args.sole_path(&mut manifest_path)?,
        }
    }

    let manifest_path = manifest_path.ok_or(USAGE)?;
    let lock_path = lock_path.ok_or("missing required --lock <xsec.lock.json> for 'ledger'")?;

    let manifest_text = read_text(&manifest_path)?;
    let manifest =
        if has_json_extension(&manifest_path) || manifest_text.trim_start().starts_with('{') {
            LedgerManifest::from_json_str(&manifest_text)?
        } else {
            LedgerManifest::from_toml_str(&manifest_text)?
        };

    let lock = read_lock_file(&lock_path)?;
    warn_legacy_residual_lock(&lock, io);
    let reg = resolve_lock_registry_if_needed(&lock, &pack_paths, true)?;
    let result = build_ledger(&manifest, &lock, reg.as_ref(), LedgerOptions { strict })?;
    print_lint_report(&result.lint_report, io);
    if let Some(path) = json_report_path {
        let report = with_final_newline(result.lint_report.to_json_pretty()?);
        write_output_file(&path, &report)?;
    }
    let denied = result.lint_report.denied_count();
    if denied > 0 {
        return Err(XsecError::LintDenied { denied }.into());
    }

    let ledger_json = if canonical {
        result.ledger.to_canonical_json()?
    } else {
        with_final_newline(result.ledger.to_pretty_json()?)
    };
    let Some(path) = output_file(&output_path) else {
        return io.out_str(&ledger_json);
    };
    write_output_file(path, &ledger_json)?;
    io.out_fmtln(format_args!(
        "Wrote {} ({} samples, sha256={:.8})",
        path.display(),
        result.ledger.payload.samples.len(),
        result.ledger.ledger_sha256
    ))
}

// ============================================================================
// Subcommand: reweight
// ============================================================================

fn cmd_reweight(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec reweight <old.lock_or_ledger.json> <new.lock_or_ledger.json> [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--match-by name|dataset] [--format text|json|csv|correctionlib] [--allow-partial] [--allow-anchor-change <sample> ...] [--trust-sample-names] [--allow-sumw-change] [--report-only] [-o <out>]";
    let mut args = Args::required("reweight", USAGE, args)?;
    let mut inputs = Vec::new();
    let mut packs = PackArgs::default();
    let mut match_by = MatchMode::Name;
    let mut format = "text";
    let mut allow_partial = false;
    let mut allow_anchor_change = BTreeSet::new();
    let mut trust_sample_names = false;
    let mut allow_sumw_change = false;
    let mut report_only = false;
    let mut out_path = None;
    while let Some(arg) = args.next()? {
        match arg {
            "--format" | "-f" => {
                format = args.value()?;
                if !matches!(format, "text" | "json" | "csv" | "correctionlib") {
                    return Err(format!(
                        "invalid reweight format '{format}' (expected text, json, csv, or correctionlib)"
                    )
                    .into());
                }
            }
            "--match-by" => match_by = parse_match_mode(args.value()?)?,
            "--pack" => packs.shared.push(args.path()?),
            "--old-pack" => packs.old.push(args.path()?),
            "--new-pack" => packs.new.push(args.path()?),
            "--no-bundled-packs" => packs.no_bundled = args.switch()?,
            "--allow-anchor-change" => {
                allow_anchor_change.insert(args.string()?);
            }
            "-o" | "--output" => out_path = Some(args.path()?),
            "--allow-partial" => allow_partial = args.switch()?,
            "--trust-sample-names" => trust_sample_names = args.switch()?,
            "--allow-sumw-change" => allow_sumw_change = args.switch()?,
            "--report-only" => report_only = args.switch()?,
            _ => inputs.push(Path::new(args.positional()?)),
        }
    }
    let [old_path, new_path] = inputs[..] else {
        return Err(USAGE.into());
    };

    let old_raw = read_text(old_path)?;
    let new_raw = read_text(new_path)?;
    let rw_opts = ReweightOptions::new()
        .with_allow_anchor_change(allow_anchor_change)
        .with_trust_sample_names(trust_sample_names)
        .with_allow_sumw_change(allow_sumw_change)
        .with_match_by(match_by);

    let old_schema = peek_json_schema(&old_raw);
    let new_schema = peek_json_schema(&new_raw);
    let plan = match (old_schema.as_deref(), new_schema.as_deref()) {
        (Some(LOCK_SCHEMA), Some(LOCK_SCHEMA)) => {
            let old_lock = LockFile::from_json_str(&old_raw)?;
            let new_lock = LockFile::from_json_str(&new_raw)?;
            let bundled = !packs.no_bundled;
            let old_reg = resolve_lock_registry_if_needed(&old_lock, &packs.old_side(), bundled)?;
            let new_reg = resolve_lock_registry_if_needed(&new_lock, &packs.new_side(), bundled)?;
            plan_reweight_with_options(
                &old_lock,
                &new_lock,
                old_reg.as_ref(),
                new_reg.as_ref(),
                &rw_opts,
            )?
        }
        (Some(LEDGER_SCHEMA), Some(LEDGER_SCHEMA)) => plan_ledger_reweight_with_options(
            &NormLedger::from_json_str(&old_raw)?,
            &NormLedger::from_json_str(&new_raw)?,
            &rw_opts,
        )?,
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "cannot reweight across mismatched schemas: '{}' has schema '{a}' while '{}' has schema '{b}' (both inputs must be 'xsec-lock/0' or both 'xsec-ledger/0')",
                old_path.display(),
                new_path.display()
            )
            .into());
        }
        (a, b) => {
            return Err(format!(
                "unsupported schema(s) for 'reweight': '{}' ({}) and '{}' ({}) — expected both 'xsec-lock/0' or both 'xsec-ledger/0'",
                old_path.display(),
                a.unwrap_or("missing/invalid JSON"),
                new_path.display(),
                b.unwrap_or("missing/invalid JSON"),
            )
            .into());
        }
    };

    let rendered = match format {
        "json" => plan.to_json_pretty(),
        "csv" => plan.to_csv(allow_partial),
        "correctionlib" => export_correctionlib_reweight(&plan, allow_partial),
        _ => Ok(plan.format_text()),
    };
    let content = match rendered {
        Err(err @ XsecError::ReweightBlocked { .. }) => {
            io.err_fmtln(format_args!("error: {err}"));
            return Err(CliError::Exit(2));
        }
        other => other?,
    };
    emit_text(&out_path, content, io)?;

    if matches!(format, "text" | "json") && plan.payload.any_must_reskim && !report_only {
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
// Subcommand: diff
// ============================================================================

fn cmd_diff(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec diff <old.lock.json> <new.lock.json> [--format text|markdown|json] [--match-by name|dataset] [--pack <path> ...] [--old-pack <path> ...] [--new-pack <path> ...] [--no-bundled-packs] [--exit-code]";
    let mut args = Args::required("diff", USAGE, args)?;
    let mut inputs = Vec::new();
    let mut fmt = DiffFormat::Text;
    let mut match_by = MatchMode::Name;
    let mut packs = PackArgs::default();
    let mut exit_code = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--format" | "-f" => {
                fmt = match args.value()? {
                    "text" => DiffFormat::Text,
                    "markdown" | "md" => DiffFormat::Markdown,
                    "json" => DiffFormat::Json,
                    other => {
                        return Err(format!(
                            "invalid diff format '{other}' (expected text, markdown, or json)"
                        )
                        .into())
                    }
                }
            }
            "--match-by" => match_by = parse_match_mode(args.value()?)?,
            "--pack" => packs.shared.push(args.path()?),
            "--old-pack" => packs.old.push(args.path()?),
            "--new-pack" => packs.new.push(args.path()?),
            "--no-bundled-packs" => packs.no_bundled = args.switch()?,
            "--exit-code" => exit_code = args.switch()?,
            _ => inputs.push(Path::new(args.positional()?)),
        }
    }
    let [old_path, new_path] = inputs[..] else {
        return Err(USAGE.into());
    };

    let old = read_lock_file(old_path)?;
    let new = read_lock_file(new_path)?;
    for (lock, side) in [(&old, packs.old_side()), (&new, packs.new_side())] {
        if !side.is_empty() || packs.no_bundled {
            lock.verify_lock_packs(&build_registry_with_options(&side, !packs.no_bundled)?)?;
        }
    }

    let diff = diff_locks_with_options(&old, &new, match_by)?;
    io.out_text(&diff.format(fmt)?)?;
    if exit_code && !diff.is_empty() {
        return Err(CliError::Exit(1));
    }
    Ok(())
}

// ============================================================================
// Subcommand: export
// ============================================================================

const EXPORT_USAGE: &str = "Usage:
  hep-xsec export <lock_or_ledger.json> --format json|csv|correctionlib|combine|combine-datacard|fig [--pack <path> ...] [--bin-name <ch>] [--signal <name> ...] [--datacard] [--era-bins] [--process-map <SAMPLE=PROC> ...] [--nuisance-only] [--nuisance-preset default|cms-run3|lhchwg] [--rename-nuisance <OLD=NEW> ...] [--allow-partial] [-o <path>]
  hep-xsec export --format fig --process <proc> --sqrt-s <TeV> [--param k=v ...] [--scan-axis <axis>] [--unit pb|fb|nb|mb] [--experiment <name>] [--status <text>] [--log-x] [--no-log-y] [--no-split-components] [--x-range <min:max>] [--y-range <min:max>] [--ratio-pad] [--title <text>] [--lumi-label <text>] [--pack <path> ...] [-o <path>]";

const COMBINE_FLAGS: &[&str] = &[
    "--bin-name",
    "--signal",
    "--datacard",
    "--era-bins",
    "--process-map",
    "--nuisance-only",
    "--nuisance-preset",
    "--rename-nuisance",
];

const FIG_FLAGS: &[&str] = &[
    "--process",
    "--sqrt-s",
    "--param",
    "--scan-axis",
    "--unit",
    "--experiment",
    "--status",
    "--title",
    "--lumi-label",
    "--x-range",
    "--y-range",
    "--ratio-pad",
    "--log-x",
    "--log-y",
    "--no-log-y",
    "--no-split-components",
];

fn parse_axis_range(flag: &str, raw: &str) -> CliResult<(f64, f64)> {
    let (lo_raw, hi_raw) = raw
        .split_once(':')
        .filter(|(_, hi)| !hi.contains(':'))
        .ok_or_else(|| format!("invalid {flag} value '{raw}' (expected <min:max>)"))?;
    let lo: f64 = lo_raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid minimum '{lo_raw}' for {flag}"))?;
    let hi: f64 = hi_raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid maximum '{hi_raw}' for {flag}"))?;
    if !lo.is_finite() || !hi.is_finite() || lo >= hi {
        return Err(format!("invalid {flag} range '{raw}': requires finite min < max").into());
    }
    Ok((lo, hi))
}

fn cmd_export(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    let mut args = Args::required("export", EXPORT_USAGE, args)?;
    let mut input_path = None;
    let mut format = None;
    let mut out_path = None;
    let mut pack_paths = Vec::new();
    let mut allow_partial = false;

    let mut datacard = false;
    let mut combine_opts = CombineOptions::new();
    let mut used_combine_flags = Vec::new();

    let mut process_query = None;
    let mut sqrt_s_tev = None;
    let mut params = BTreeMap::new();
    let mut scan_axis = None;
    let mut fig_opts = FigOptions::default();
    let mut used_fig_flags = Vec::new();

    while let Some(arg) = args.next()? {
        if COMBINE_FLAGS.contains(&arg) {
            used_combine_flags.push(arg);
        } else if FIG_FLAGS.contains(&arg) {
            used_fig_flags.push(arg);
        }
        match arg {
            "--format" | "-f" => format = Some(args.value()?),
            "-o" | "--output" => out_path = Some(args.path()?),
            "--pack" => pack_paths.push(args.path()?),
            "--allow-partial" => allow_partial = args.switch()?,

            "--bin-name" => combine_opts.bin_name = args.string()?,
            "--signal" => combine_opts.signal_processes.push(args.string()?),
            "--datacard" => datacard = args.switch()?,
            "--era-bins" => combine_opts.era_bins = args.switch()?,
            "--process-map" => {
                let (sample, process) = parse_kv_flag(arg, args.value()?, "SAMPLE=PROC")?;
                combine_opts.process_map.insert(sample, process);
            }
            "--nuisance-only" => combine_opts.nuisance_only = args.switch()?,
            "--nuisance-preset" => {
                combine_opts.nuisance_preset = parse_nuisance_preset(args.value()?)?;
            }
            "--rename-nuisance" => {
                let (old, new) = parse_kv_flag(arg, args.value()?, "OLD=NEW")?;
                combine_opts.nuisance_rename.insert(old, new);
            }

            "--process" => process_query = Some(args.value()?),
            "--sqrt-s" => sqrt_s_tev = Some(args.number()?),
            "--param" => args.param(&mut params)?,
            "--scan-axis" => scan_axis = Some(args.value()?),
            "--unit" => fig_opts.unit = parse_xsec_unit(args.value()?)?,
            "--experiment" => fig_opts.experiment = args.string()?,
            "--status" => fig_opts.status = args.string()?,
            "--title" => fig_opts.title = Some(args.string()?),
            "--lumi-label" => fig_opts.lumi_label = Some(args.string()?),
            "--x-range" => fig_opts.x_range = Some(parse_axis_range(arg, args.value()?)?),
            "--y-range" => fig_opts.y_range = Some(parse_axis_range(arg, args.value()?)?),
            "--ratio-pad" => fig_opts.ratio_pad = args.switch()?,
            "--log-x" => fig_opts.log_x = args.switch()?,
            "--log-y" => fig_opts.log_y = args.switch()?,
            "--no-log-y" => fig_opts.log_y = !args.switch()?,
            "--no-split-components" => fig_opts.split_components = !args.switch()?,
            _ => args.sole_path(&mut input_path)?,
        }
    }

    let format = format
        .ok_or("missing required --format json|csv|correctionlib|combine|combine-datacard|fig")?;
    let is_combine = matches!(format, "combine" | "combine-datacard" | "datacard");
    if format != "fig" && !used_fig_flags.is_empty() {
        return Err(format!(
            "fig-only option(s) {} are only valid with '--format fig'",
            used_fig_flags.join(", ")
        )
        .into());
    }
    if !is_combine && !used_combine_flags.is_empty() {
        return Err(format!(
            "combine-only option(s) {} are only valid with '--format combine' or '--format combine-datacard'",
            used_combine_flags.join(", ")
        )
        .into());
    }

    if let Some(query) = process_query {
        if input_path.is_some() {
            return Err(
                "cannot combine a positional lockfile path with --process for 'export --format fig'"
                    .into(),
            );
        }
        let sqrt_s = SqrtSGeV::from_tev(sqrt_s_tev.ok_or(
            "missing required --sqrt-s <TeV> when exporting a process curve with --format fig",
        )?)?;
        let reg = build_registry(&pack_paths)?;
        let curve = export_fig_process_curve(&reg, query, sqrt_s, &params, scan_axis, &fig_opts)?;
        return emit_text(&out_path, curve, io);
    }
    if sqrt_s_tev.is_some() || !params.is_empty() || scan_axis.is_some() {
        return Err(
            "--process, --sqrt-s, --param, and --scan-axis are only valid with '--format fig --process <id>'"
                .into(),
        );
    }

    let input_path = input_path.ok_or(
        "usage: hep-xsec export <lock_or_ledger.json> --format json|csv|correctionlib|combine|combine-datacard|fig",
    )?;
    let raw = read_text(&input_path)?;
    let names_nuisances = is_combine || format == "correctionlib";
    let load_ledger = |io: &mut CliIo<'_>| -> CliResult<NormLedger> {
        let ledger = NormLedger::from_json_str(&raw)?;
        if names_nuisances {
            warn_legacy_residual_ledger(&ledger, io);
        }
        Ok(ledger)
    };
    let load_lock = |io: &mut CliIo<'_>| -> CliResult<(LockFile, Option<PackRegistry>)> {
        let lock = LockFile::from_json_str(&raw)?;
        if names_nuisances {
            warn_legacy_residual_lock(&lock, io);
        }
        let reg = resolve_lock_registry_if_needed(&lock, &pack_paths, true)?;
        Ok((lock, reg))
    };

    let schema = peek_json_schema(&raw);
    let content = match (format, schema.as_deref()) {
        ("json", Some(LEDGER_SCHEMA)) => export_ledger_json(&load_ledger(io)?)?,
        ("json", Some(REWEIGHT_SCHEMA)) => {
            return Err("--format json requires an 'xsec-lock/0' lockfile or 'xsec-ledger/0' ledger (got 'xsec-reweight/0')".into());
        }
        ("json", _) => match load_lock(io)? {
            (lock, Some(reg)) => export_json_resolved(&lock, &reg)?,
            (lock, None) => export_json(&lock)?,
        },
        ("csv", Some(LEDGER_SCHEMA)) => export_ledger_csv(&load_ledger(io)?)?,
        ("csv", Some(REWEIGHT_SCHEMA)) => {
            ReweightPlan::from_json_str(&raw)?.to_csv(allow_partial)?
        }
        ("csv", _) => match load_lock(io)? {
            (lock, Some(reg)) => export_csv_resolved(&lock, &reg)?,
            (lock, None) => export_csv(&lock)?,
        },
        ("correctionlib", Some(LEDGER_SCHEMA)) => export_correctionlib_ledger(&load_ledger(io)?)?,
        ("correctionlib", Some(REWEIGHT_SCHEMA)) => {
            export_correctionlib_reweight(&ReweightPlan::from_json_str(&raw)?, allow_partial)?
        }
        ("correctionlib", _) => {
            let (lock, reg) = load_lock(io)?;
            export_correctionlib_lock(&lock, reg.as_ref())?
        }
        ("combine" | "combine-datacard" | "datacard", schema) => {
            let emit_datacard = datacard || format != "combine";
            validate_datacard_signal_requirement(emit_datacard, &combine_opts)?;
            let combined = match schema {
                Some(LEDGER_SCHEMA) => build_combine_from_ledger(&load_ledger(io)?, &combine_opts)?,
                Some(REWEIGHT_SCHEMA) => {
                    return Err("--format combine requires an 'xsec-lock/0' lockfile or 'xsec-ledger/0' ledger (got 'xsec-reweight/0')".into());
                }
                _ => {
                    let (lock, reg) = load_lock(io)?;
                    build_combine_from_lock(&lock, reg.as_ref(), &combine_opts)?
                }
            };
            if emit_datacard {
                export_combine_datacard(&combined, &combine_opts)?
            } else {
                export_combine_json(&combined)?
            }
        }
        ("fig", Some(other @ (LEDGER_SCHEMA | REWEIGHT_SCHEMA))) => {
            return Err(format!(
                "--format fig requires an 'xsec-lock/0' lockfile or '--process <id> --sqrt-s <TeV>' (got '{other}')"
            )
            .into());
        }
        ("fig", _) => {
            let (lock, reg) = load_lock(io)?;
            export_fig_lock(&lock, reg.as_ref(), &fig_opts)?
        }
        (other, _) => {
            return Err(format!(
                "invalid export format '{other}' (expected json, csv, correctionlib, combine, combine-datacard, or fig)"
            )
            .into());
        }
    };
    emit_text(&out_path, content, io)
}

// ============================================================================
// Subcommand: table
// ============================================================================

fn cmd_table(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec table <xsec.lock.json> --format latex|markdown [--group-by era|process|none] [--units pb|fb|auto] [--rounding sigfig|pdg] [--siunitx] [--longtable] [--provenance-appendix] [--caption <text>] [--bib <refs.bib>] [-o <path>] [--pack <path> ...] [--offline]";
    let mut args = Args::required("table", USAGE, args)?;
    let mut lock_path = None;
    let mut opts = LatexOptions::default();
    let mut bib_path = None;
    let mut out_path = None;
    let mut pack_paths = Vec::new();
    let mut offline = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--format" | "-f" => {
                opts.format = choose(
                    "table format",
                    args.value()?,
                    &[
                        ("latex", LatexTableFormat::Latex),
                        ("tex", LatexTableFormat::Latex),
                        ("markdown", LatexTableFormat::Markdown),
                        ("md", LatexTableFormat::Markdown),
                    ],
                    "latex or markdown",
                )?;
            }
            "--group-by" => {
                opts.group_by = choose(
                    arg,
                    args.value()?,
                    &[
                        ("era", LatexGroupBy::Era),
                        ("process", LatexGroupBy::Process),
                        ("none", LatexGroupBy::None),
                    ],
                    "era, process, or none",
                )?;
            }
            "--units" => {
                opts.units = choose(
                    arg,
                    args.value()?,
                    &[
                        ("pb", LatexUnits::Pb),
                        ("fb", LatexUnits::Fb),
                        ("auto", LatexUnits::Auto),
                    ],
                    "pb, fb, or auto",
                )?;
            }
            "--rounding" => {
                opts.rounding = choose(
                    arg,
                    &args.value()?.to_ascii_lowercase(),
                    &[
                        ("sigfig", LatexRounding::SigFig2),
                        ("sigfig2", LatexRounding::SigFig2),
                        ("pdg", LatexRounding::Pdg354),
                        ("pdg354", LatexRounding::Pdg354),
                    ],
                    "pdg or sigfig",
                )?;
            }
            "--siunitx" => opts.siunitx = args.switch()?,
            "--longtable" => opts.longtable = args.switch()?,
            "--provenance-appendix" => opts.provenance_appendix = args.switch()?,
            "--offline" => offline = args.switch()?,
            "--caption" => opts.caption = Some(args.string()?),
            "--bib" => bib_path = Some(args.path()?),
            "-o" | "--output" => out_path = Some(args.path()?),
            "--pack" => pack_paths.push(args.path()?),
            _ => args.sole_path(&mut lock_path)?,
        }
    }

    let lock_path = lock_path.ok_or("usage: hep-xsec table <xsec.lock.json> [options...]")?;
    let lock = read_lock_file(&lock_path)?;
    let reg = resolve_lock_explain_registry(&lock, &pack_paths, offline)?;
    let rendered = export_table_resolved(&lock, reg.as_ref(), &opts)?;
    match output_file(&out_path) {
        Some(path) => write_output_file(path, &rendered)?,
        None => io.out_str(&rendered)?,
    }
    if let Some(path) = bib_path {
        write_output_file(&path, &export_bibtex(&lock))?;
    }
    Ok(())
}

// ============================================================================
// Subcommand: import (Fix 19: explicit --sqrt-s + --license)
// ============================================================================

fn cmd_import(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage:
  hep-xsec import pmg <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--source-key <key>] [--license <spdx>]
  hep-xsec import genxsec <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--process <slug>] [--matching none|mlm|fxfx|ckkw|unknown] [--license <spdx>]
  hep-xsec import xsdb <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--license <spdx>]
  hep-xsec import susy-wg <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--format auto|fuenfundachtzig|hepi] [--license <spdx>]";
    let Some((source, rest)) = args.split_first() else {
        return Err(CliError::Help(USAGE));
    };
    match source.as_str() {
        "-h" | "--help" => Err(CliError::Help(USAGE)),
        "pmg" => cmd_import_pmg(rest, io),
        "genxsec" => cmd_import_genxsec(rest, io),
        "xsdb" => cmd_import_xsdb(rest, io),
        "susy-wg" => cmd_import_susy_wg(rest, io),
        other => Err(format!(
            "unknown import source '{other}' (expected pmg, genxsec, xsdb, or susy-wg)"
        )
        .into()),
    }
}

/// Options shared by every importer.
struct ImportArgs {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    pack_id: String,
    edition: String,
    sqrt_s_tev: Option<f64>,
    license: String,
}

impl ImportArgs {
    fn new(pack_id: &str) -> Self {
        Self {
            input: None,
            output: None,
            pack_id: pack_id.to_string(),
            edition: "imported".to_string(),
            sqrt_s_tev: None,
            license: DEFAULT_IMPORT_LICENSE.to_string(),
        }
    }

    /// Handle an argument no importer-specific option claimed.
    fn accept(&mut self, arg: &str, args: &mut Args<'_>) -> CliResult {
        match arg {
            "-o" | "--output" => self.output = Some(args.path()?),
            "--pack-id" => self.pack_id = args.string()?,
            "--edition" => self.edition = args.string()?,
            "--sqrt-s" => self.sqrt_s_tev = Some(args.number()?),
            "--license" => {
                self.license = args.value()?.trim().to_string();
                if self.license.is_empty() {
                    return Err("--license value cannot be empty".into());
                }
            }
            _ => args.sole_path(&mut self.input)?,
        }
        Ok(())
    }

    /// Provenance metadata naming the input file and hashing its contents.
    fn meta(&self, input: &Path, raw: &str) -> ImportMeta {
        let name = match input.file_name().and_then(|name| name.to_str()) {
            Some(name) => name.to_string(),
            None => input.display().to_string(),
        };
        ImportMeta::from_content(name, raw).with_license(self.license.as_str())
    }

    /// Check that the generated pack parses, then write it to `-o` or print it.
    fn emit(
        &self,
        pack_toml: &str,
        tables: &BTreeMap<String, String>,
        summary: impl Fn(std::path::Display<'_>) -> String,
        io: &mut CliIo<'_>,
    ) -> CliResult {
        Pack::from_toml_str(pack_toml, |name| tables.get(name).map(String::as_str))?;
        let Some(out) = &self.output else {
            if !tables.is_empty() {
                io.err_fmtln(format_args!(
                    "warning: {} companion CSV table(s) were generated; pass -o <pack.toml> to write them to disk",
                    tables.len()
                ));
            }
            return io.out_str(pack_toml);
        };
        let base_dir = out.parent().unwrap_or_else(|| Path::new("."));
        for (rel_path, csv) in tables {
            validate_relative_subpath(rel_path, out, "CSV table")?;
            write_output_file(&base_dir.join(rel_path), csv)?;
        }
        write_output_file(out, pack_toml)?;
        io.out_line(&summary(out.display()))
    }
}

/// Require an energy, given or inferred, within the supported range.
fn checked_energy(sqrt_s_tev: Option<f64>, missing: &str) -> CliResult<f64> {
    let tev = sqrt_s_tev.ok_or(missing)?;
    SqrtSGeV::from_tev(tev)?;
    Ok(tev)
}

/// The first energy, provided every record declares one and all agree to the GeV.
fn single_energy_tev(energies: impl Iterator<Item = Option<f64>>) -> Option<f64> {
    let mut found: Option<(SqrtSGeV, f64)> = None;
    for energy in energies {
        let tev = energy?;
        let sqrt_s = SqrtSGeV::from_tev(tev).ok()?;
        if found.get_or_insert((sqrt_s, tev)).0 != sqrt_s {
            return None;
        }
    }
    found.map(|(_, tev)| tev)
}

fn cmd_import_pmg(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import pmg <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--source-key <key>] [--license <spdx>]";
    let mut args = Args::required("import pmg", USAGE, args)?;
    let mut import = ImportArgs::new("atlas-pmg");
    let mut source_key = "ATLAS:PMGxsecDB";
    while let Some(arg) = args.next()? {
        match arg {
            "--source-key" => source_key = args.value()?,
            _ => import.accept(arg, &mut args)?,
        }
    }

    let input = import.input.as_deref().ok_or(USAGE)?;
    let sqrt_s_tev = checked_energy(
        import.sqrt_s_tev,
        "missing required --sqrt-s <TeV> for 'import pmg' (PMG tables do not encode center-of-mass energy; pass e.g. --sqrt-s 13.6)",
    )?;
    let raw = read_text(input)?;
    let db = PmgDatabase::parse_str(&raw)?;
    let pack_toml = db.to_pack_toml_with_meta(
        &import.pack_id,
        &import.edition,
        sqrt_s_tev,
        source_key,
        &import.meta(input, &raw),
    )?;
    let summary =
        |out: std::path::Display<'_>| format!("Imported {} PMG rows into {out}", db.len());
    import.emit(&pack_toml, &BTreeMap::new(), summary, io)
}

fn cmd_import_genxsec(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import genxsec <path> --sqrt-s <TeV> [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--process <slug>] [--matching none|mlm|fxfx|ckkw|unknown] [--license <spdx>]";
    let mut args = Args::required("import genxsec", USAGE, args)?;
    let mut import = ImportArgs::new("cms-genxsec");
    let mut process_slug = "sample";
    let mut matching = MatchingScheme::Unknown;
    while let Some(arg) = args.next()? {
        match arg {
            "--process" => process_slug = args.value()?,
            "--matching" => {
                matching = choose(
                    arg,
                    &args.value()?.to_ascii_lowercase(),
                    &[
                        ("none", MatchingScheme::None),
                        ("mlm", MatchingScheme::Mlm),
                        ("fxfx", MatchingScheme::Fxfx),
                        ("ckkw", MatchingScheme::Ckkw),
                        ("unknown", MatchingScheme::Unknown),
                    ],
                    "none, mlm, fxfx, ckkw, or unknown",
                )?;
            }
            _ => import.accept(arg, &mut args)?,
        }
    }

    let input = import.input.as_deref().ok_or(USAGE)?;
    let sqrt_s_tev = checked_energy(
        import.sqrt_s_tev,
        "missing required --sqrt-s <TeV> for 'import genxsec' (GenXSecAnalyzer logs do not encode center-of-mass energy; pass e.g. --sqrt-s 13.6)",
    )?;
    let raw = read_text(input)?;
    let pack_toml = GenXSecReport::parse_str(&raw)?.to_pack_toml_with_meta(
        &import.pack_id,
        &import.edition,
        process_slug,
        sqrt_s_tev,
        matching,
        &import.meta(input, &raw),
    )?;
    let summary = |out: std::path::Display<'_>| {
        format!(
            "Imported GenXSecAnalyzer report into {out} (process '{}:{process_slug}')",
            import.pack_id
        )
    };
    import.emit(&pack_toml, &BTreeMap::new(), summary, io)
}

fn cmd_import_xsdb(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import xsdb <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--license <spdx>]";
    let mut args = Args::required("import xsdb", USAGE, args)?;
    let mut import = ImportArgs::new("cms-xsdb");
    while let Some(arg) = args.next()? {
        import.accept(arg, &mut args)?;
    }

    let input = import.input.as_deref().ok_or(USAGE)?;
    let raw = read_text(input)?;
    let report = parse_xsdb_json(&raw)?;
    let quarantined = report.quarantined.len();
    if quarantined > 0 {
        io.err_fmtln(format_args!(
            "warning: quarantined {quarantined} invalid/zero-xsec XSDB record(s)"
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

    let declared = || single_energy_tev(report.records.iter().map(|rec| rec.energy_tev));
    let sqrt_s_tev = checked_energy(
        import.sqrt_s_tev.or_else(declared),
        "missing required --sqrt-s <TeV> for 'import xsdb' (XSDB input does not declare a single unambiguous energy across all records; pass e.g. --sqrt-s 13.6)",
    )?;
    let pack_toml = report.to_pack_toml_with_meta(
        &import.pack_id,
        &import.edition,
        sqrt_s_tev,
        &import.meta(input, &raw),
    )?;
    let summary = |out: std::path::Display<'_>| {
        format!(
            "Imported {} valid XSDB record(s) into {out} ({quarantined} quarantined)",
            report.records.len()
        )
    };
    import.emit(&pack_toml, &BTreeMap::new(), summary, io)
}

fn cmd_import_susy_wg(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec import susy-wg <path> [--sqrt-s <TeV>] [-o <pack.toml>] [--pack-id <id>] [--edition <ed>] [--format auto|fuenfundachtzig|hepi] [--license <spdx>]";
    let mut args = Args::required("import susy-wg", USAGE, args)?;
    let mut import = ImportArgs::new("lhc-susy-wg");
    let mut format = SusyWgFormat::Auto;
    while let Some(arg) = args.next()? {
        match arg {
            "--format" | "-f" => {
                format = choose(
                    "--format",
                    args.value()?,
                    &[
                        ("auto", SusyWgFormat::Auto),
                        ("fuenfundachtzig", SusyWgFormat::Fuenfundachtzig),
                        ("hepi", SusyWgFormat::Hepi),
                    ],
                    "auto, fuenfundachtzig, or hepi",
                )?;
            }
            _ => import.accept(arg, &mut args)?,
        }
    }

    let input = import.input.as_deref().ok_or(USAGE)?;
    let raw = read_text(input)?;
    let sqrt_s_tev = match import.sqrt_s_tev {
        None => infer_susy_wg_energy_tev(&raw)?,
        given => given,
    };
    let sqrt_s_tev = checked_energy(
        sqrt_s_tev,
        "missing required --sqrt-s <TeV> for 'import susy-wg' (input JSON carries no unambiguous embedded energy; pass e.g. --sqrt-s 13.0 or --sqrt-s 13.6)",
    )?;
    let imported = import_susy_wg_json_with_meta(
        &raw,
        &import.pack_id,
        &import.edition,
        sqrt_s_tev,
        format,
        &import.meta(input, &raw),
    )?;
    if imported.skipped_points > 0 {
        io.err_fmtln(format_args!(
            "warning: skipped {} invalid (NaN/non-positive) SUSY-WG grid point(s)",
            imported.skipped_points
        ));
    }
    let summary = |out: std::path::Display<'_>| {
        format!(
            "Imported {} SUSY-WG process(es) (+ {} CSV table(s)) into {out}",
            imported.process_count,
            imported.tables.len()
        )
    };
    import.emit(&imported.pack_toml, &imported.tables, summary, io)
}

fn infer_susy_wg_energy_tev(raw: &str) -> CliResult<Option<f64>> {
    let root: Value =
        serde_json::from_str(&crate::import::susy_wg::sanitize_bare_nonfinite_json(raw))?;
    let documents = match &root {
        Value::Array(items) => items.as_slice(),
        single => std::slice::from_ref(single),
    };
    Ok(single_energy_tev(documents.iter().map(|doc| {
        embedded_energies_tev(doc.as_object()?).find_map(|(_, energy)| energy.ok().flatten())
    })))
}

// ============================================================================
// Subcommands: check & audit
// ============================================================================

fn cmd_check(args: &[String], io: &mut CliIo<'_>) -> CliResult {
    const USAGE: &str = "Usage: hep-xsec check <table.csv|json> [--format auto|csv|json] [--json]";
    let mut args = Args::required("check", USAGE, args)?;
    let mut table_path = None;
    let mut format = TableFormat::Auto;
    let mut as_json = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--format" | "-f" => format = parse_table_format(args.value()?)?,
            "--json" => as_json = args.switch()?,
            _ => args.sole_path(&mut table_path)?,
        }
    }

    let table_path = table_path.ok_or("usage: hep-xsec check <table.csv|json>")?;
    let report = check_table_str(&read_text(&table_path)?, format)?;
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
    let mut args = Args::required("audit", USAGE, args)?;
    let mut table_path = None;
    let mut lock_path = None;
    let mut pack_paths = Vec::new();
    let mut format = TableFormat::Auto;
    let mut rel_tol = 1e-4;
    let mut unc_tol = 0.01;
    let mut as_json = false;
    while let Some(arg) = args.next()? {
        match arg {
            "--against" => lock_path = Some(args.path()?),
            "--pack" => pack_paths.push(args.path()?),
            "--format" | "-f" => format = parse_table_format(args.value()?)?,
            "--rel-tol" => rel_tol = args.number()?,
            "--unc-tol" => unc_tol = args.number()?,
            "--json" => as_json = args.switch()?,
            _ => args.sole_path(&mut table_path)?,
        }
    }

    if !unc_tol.is_finite() || unc_tol < 0.0 {
        return Err(XsecError::value("unc_rel_tol", unc_tol, "must be finite and >= 0").into());
    }
    let table_path =
        table_path.ok_or("usage: hep-xsec audit <table.csv|json> --against <xsec.lock.json>")?;
    let lock_path = lock_path.ok_or("missing required --against <xsec.lock.json>")?;
    let raw = read_text(&table_path)?;
    let lock = read_lock_file(&lock_path)?;
    warn_legacy_residual_lock(&lock, io);
    let reg = resolve_lock_registry_if_needed(&lock, &pack_paths, true)?;
    let report =
        audit_table_against_lock_full(&raw, format, &lock, reg.as_ref(), rel_tol, Some(unc_tol))?;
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

// ============================================================================
// Option parsers
// ============================================================================

/// Map an option's spelling to its value; `expected` lists the documented spellings.
fn choose<T: Copy>(option: &str, raw: &str, choices: &[(&str, T)], expected: &str) -> CliResult<T> {
    choices
        .iter()
        .find(|(spelling, _)| *spelling == raw)
        .map(|&(_, value)| value)
        .ok_or_else(|| format!("invalid {option} '{raw}' (expected {expected})").into())
}

fn parse_table_format(raw: &str) -> CliResult<TableFormat> {
    choose(
        "--format",
        raw,
        &[
            ("auto", TableFormat::Auto),
            ("csv", TableFormat::Csv),
            ("json", TableFormat::Json),
        ],
        "auto, csv, or json",
    )
}

fn parse_match_mode(raw: &str) -> CliResult<MatchMode> {
    choose(
        "--match-by",
        &raw.to_ascii_lowercase(),
        &[("name", MatchMode::Name), ("dataset", MatchMode::Dataset)],
        "name or dataset",
    )
}

fn parse_nuisance_preset(raw: &str) -> CliResult<NuisancePreset> {
    choose(
        "--nuisance-preset",
        &raw.to_ascii_lowercase(),
        &[
            ("default", NuisancePreset::Default),
            ("cms-run3", NuisancePreset::CmsRun3),
            ("cms_run3", NuisancePreset::CmsRun3),
            ("lhchwg", NuisancePreset::Lhchwg),
        ],
        "default, cms-run3, or lhchwg",
    )
}

fn parse_xsec_unit(raw: &str) -> CliResult<XsecUnit> {
    choose(
        "--unit",
        &raw.to_ascii_lowercase(),
        &[
            ("pb", XsecUnit::Pb),
            ("fb", XsecUnit::Fb),
            ("nb", XsecUnit::Nb),
            ("mb", XsecUnit::Mb),
        ],
        "pb, fb, nb, or mb",
    )
}

fn parse_kv_flag(flag: &str, raw: &str, placeholder: &str) -> CliResult<(String, String)> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("{flag} must be formatted as {placeholder}"))?;
    let (key, value) = (key.trim(), value.trim());
    if key.is_empty() || value.is_empty() {
        return Err(format!(
            "{flag} requires non-empty key and value ({placeholder}), got '{raw}'"
        )
        .into());
    }
    Ok((key.to_string(), value.to_string()))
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

// ============================================================================
// Filesystem helpers
// ============================================================================

fn build_registry(extra_packs: &[PathBuf]) -> CliResult<PackRegistry> {
    build_registry_with_options(extra_packs, true)
}

fn build_registry_with_options(
    extra_packs: &[PathBuf],
    include_bundled: bool,
) -> CliResult<PackRegistry> {
    let mut reg = PackRegistry::new();
    #[cfg(feature = "bundled-packs")]
    if include_bundled {
        reg = crate::bundled_registry()?;
    }
    #[cfg(not(feature = "bundled-packs"))]
    let _ = include_bundled;

    for path in extra_packs {
        reg.mount(load_pack_from_path(path)?)?;
    }
    reg.check_alias_uniqueness()?;
    Ok(reg)
}

fn load_pack_from_path(path: &Path) -> CliResult<Pack> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read pack '{}': {e}", path.display()))?;
    let is_json = has_json_extension(path);
    let document: Value = if is_json {
        serde_json::from_str(&raw)?
    } else {
        let doc: toml::Value = toml::from_str(&raw)?;
        if let Some((key_path, bad)) = crate::sample::find_non_finite_toml_float(&doc, "") {
            return Err(format!(
                "pack '{}' contains non-finite float ({bad}) at TOML key '{key_path}'",
                path.display()
            )
            .into());
        }
        serde_json::to_value(doc)?
    };

    let mut tables: BTreeMap<&str, String> = BTreeMap::new();
    for rel in table_refs(&document) {
        validate_relative_subpath(rel, path, "table")?;
        let full = parent_dir(path).join(rel);
        let csv = fs::read_to_string(&full).map_err(|e| {
            format!(
                "failed to read CSV table '{}' referenced by '{}': {e}",
                full.display(),
                path.display()
            )
        })?;
        tables.insert(rel, csv);
    }

    let resolver = |name: &str| tables.get(name).map(String::as_str);
    Ok(if is_json {
        Pack::from_json_str(&raw, resolver)?
    } else {
        Pack::from_toml_str(&raw, resolver)?
    })
}

/// The files named by `process[*].table` and `br[*].table`, ignoring `x-*` extension maps.
fn table_refs(pack: &Value) -> BTreeSet<&str> {
    ["process", "br"]
        .into_iter()
        .filter_map(|section| pack.get(section)?.as_array())
        .flatten()
        .filter_map(|entry| entry.get("table")?.as_str())
        .collect()
}

fn validate_relative_subpath(rel: &str, owner: &Path, kind: &str) -> CliResult {
    let escapes = Path::new(rel).components().any(|part| {
        matches!(
            part,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    });
    if rel.trim().is_empty() || escapes {
        return Err(format!(
            "'{}' references disallowed {kind} path '{rel}' (must be a clean relative path without '..')",
            owner.display()
        )
        .into());
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn has_json_extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

fn read_text(path: &Path) -> CliResult<String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read '{}': {e}", path.display()).into())
}

fn read_lock_file(path: &Path) -> CliResult<LockFile> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read lockfile '{}': {e}", path.display()))?;
    Ok(LockFile::from_json_str(&text)?)
}

fn peek_json_schema(raw: &str) -> Option<String> {
    let doc: Value = serde_json::from_str(raw).ok()?;
    doc.get("schema")?.as_str().map(str::to_string)
}

/// Mount packs only when the caller chose them or a deferred sample needs evaluating.
fn resolve_lock_registry_if_needed(
    lock: &LockFile,
    pack_paths: &[PathBuf],
    include_bundled: bool,
) -> CliResult<Option<PackRegistry>> {
    let has_off_node = lock
        .payload
        .samples
        .values()
        .any(|s| !s.exact_node && s.xsec_pb.is_none());
    if has_off_node || !pack_paths.is_empty() || !include_bundled {
        return build_registry_with_options(pack_paths, include_bundled).map(Some);
    }
    Ok(None)
}

/// The file named by `-o`, or `None` for stdout (no `-o`, or `-o -`).
fn output_file(out_path: &Option<PathBuf>) -> Option<&Path> {
    out_path.as_deref().filter(|path| path.as_os_str() != "-")
}

/// Write newline-terminated `content` to the `-o` target.
fn emit_text(out_path: &Option<PathBuf>, content: String, io: &mut CliIo<'_>) -> CliResult {
    match output_file(out_path) {
        Some(path) => write_output_file(path, &with_final_newline(content)),
        None => io.out_text(&content),
    }
}

fn with_final_newline(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn write_output_file(path: &Path, content: &str) -> CliResult {
    if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    fs::write(path, content)
        .map_err(|e| format!("failed to write '{}': {e}", path.display()).into())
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
        let argv = svec(&["--sqrt-s=13.6", "--param", "m_h=125.09", "-o", "out.json"]);
        let mut args = Args::new("test", "usage", &argv);
        assert_eq!(args.next().unwrap(), Some("--sqrt-s"));
        assert_eq!(args.value().unwrap(), "13.6");
        assert_eq!(args.next().unwrap(), Some("--param"));
        assert_eq!(args.value().unwrap(), "m_h=125.09");
        assert_eq!(args.next().unwrap(), Some("-o"));
        assert_eq!(args.value().unwrap(), "out.json");
        assert_eq!(args.next().unwrap(), None);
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
