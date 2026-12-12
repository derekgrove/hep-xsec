use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::Result;
use crate::export::bib::bibtex_cite_key;
use crate::export::json::resolve_off_node_sample;
use crate::lock::{LockFile, LockedFactors, LockedSample, PackRegistry};
use crate::unc::AsymRel;

/// Output markup format for [`export_table`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LatexTableFormat {
    #[default]
    Latex,
    Markdown,
}

/// Grouping dimension for rows in [`export_table`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LatexGroupBy {
    Era,
    Process,
    #[default]
    None,
}

/// Cross-section display unit strategy for [`export_table`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LatexUnits {
    Pb,
    Fb,
    /// Automatically choose `fb` when `|sigma| < 1.0 pb`, and `pb` otherwise.
    #[default]
    Auto,
}

/// Rounding rule for cross-section and uncertainty formatting in [`export_table`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LatexRounding {
    /// Fixed 2-significant-digit uncertainty rounding (v0.1 default).
    #[default]
    SigFig2,
    /// Particle Data Group Rule-354 rounding (2 digits for 100..=354, 1 digit for 355..=949,
    /// round up to 1000 keeping 2 digits for 950..=999) while preserving consistent asymmetric precision.
    Pdg354,
}

/// Configuration for the Analysis Note table exporter ([`export_table`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatexOptions {
    pub format: LatexTableFormat,
    pub group_by: LatexGroupBy,
    pub units: LatexUnits,
    pub rounding: LatexRounding,
    pub siunitx: bool,
    pub longtable: bool,
    pub provenance_appendix: bool,
    pub caption: Option<String>,
}

impl LatexOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_format(mut self, format: LatexTableFormat) -> Self {
        self.format = format;
        self
    }

    pub fn with_group_by(mut self, group_by: LatexGroupBy) -> Self {
        self.group_by = group_by;
        self
    }

    pub fn with_units(mut self, units: LatexUnits) -> Self {
        self.units = units;
        self
    }

    pub fn with_rounding(mut self, rounding: LatexRounding) -> Self {
        self.rounding = rounding;
        self
    }

    pub fn with_siunitx(mut self, siunitx: bool) -> Self {
        self.siunitx = siunitx;
        self
    }

    pub fn with_longtable(mut self, longtable: bool) -> Self {
        self.longtable = longtable;
        self
    }

    pub fn with_provenance_appendix(mut self, provenance_appendix: bool) -> Self {
        self.provenance_appendix = provenance_appendix;
        self
    }

    pub fn with_caption(mut self, caption: impl Into<String>) -> Self {
        self.caption = Some(caption.into());
        self
    }
}

impl Default for LatexOptions {
    fn default() -> Self {
        Self {
            format: LatexTableFormat::Latex,
            group_by: LatexGroupBy::None,
            units: LatexUnits::Auto,
            rounding: LatexRounding::SigFig2,
            siunitx: false,
            longtable: false,
            provenance_appendix: false,
            caption: None,
        }
    }
}

fn greek_math_macro(ch: char) -> Option<&'static str> {
    match ch {
        'α' => Some("\\alpha"),
        'β' => Some("\\beta"),
        'γ' => Some("\\gamma"),
        'δ' => Some("\\delta"),
        'ε' => Some("\\varepsilon"),
        'λ' => Some("\\lambda"),
        'μ' => Some("\\mu"),
        'ν' => Some("\\nu"),
        'π' => Some("\\pi"),
        'ρ' => Some("\\rho"),
        'σ' => Some("\\sigma"),
        'τ' => Some("\\tau"),
        'χ' => Some("\\chi"),
        'Γ' => Some("\\Gamma"),
        'Δ' => Some("\\Delta"),
        'Λ' => Some("\\Lambda"),
        'Σ' => Some("\\Sigma"),
        'Ω' => Some("\\Omega"),
        _ => None,
    }
}

/// Escape LaTeX special characters and common physics Unicode symbols in plain text
/// (sample names, process IDs, captions, footnotes, and provenance labels).
///
/// Uses `\ensuremath{...}` for Greek/math/superscript/overbar symbols so the output compiles cleanly
/// in BOTH text mode and math mode under `pdflatex`.
/// Never call this on `\cite{...}` keys or raw math-mode expressions.
pub fn escape_latex(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{0304}' {
            out.push_str("\\ensuremath{\\bar{}}");
            continue;
        }
        if chars.peek() == Some(&'\u{0304}') {
            if let Some(mac) = greek_math_macro(ch) {
                chars.next();
                let _ = write!(&mut out, "\\ensuremath{{\\bar{{{mac}}}}}");
                continue;
            }
            if ch.is_ascii_alphanumeric() {
                chars.next();
                let _ = write!(&mut out, "\\ensuremath{{\\bar{{{ch}}}}}");
                continue;
            }
        }
        if let Some(mac) = greek_math_macro(ch) {
            let _ = write!(&mut out, "\\ensuremath{{{mac}}}");
            continue;
        }
        match ch {
            '\\' => out.push_str("\\textbackslash{}"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '_' => out.push_str("\\_"),
            '%' => out.push_str("\\%"),
            '&' => out.push_str("\\&"),
            '#' => out.push_str("\\#"),
            '$' => out.push_str("\\$"),
            '~' => out.push_str("\\textasciitilde{}"),
            '^' => out.push_str("\\textasciicircum{}"),
            // Common math operators, relations, arrows, punctuation, and superscripts
            '±' => out.push_str("\\ensuremath{\\pm}"),
            '×' => out.push_str("\\ensuremath{\\times}"),
            '·' => out.push_str("\\ensuremath{\\cdot}"),
            '≤' => out.push_str("\\ensuremath{\\leq}"),
            '≥' => out.push_str("\\ensuremath{\\geq}"),
            '≠' => out.push_str("\\ensuremath{\\neq}"),
            '≈' => out.push_str("\\ensuremath{\\approx}"),
            '→' => out.push_str("\\ensuremath{\\to}"),
            '←' => out.push_str("\\ensuremath{\\leftarrow}"),
            '√' => out.push_str("\\ensuremath{\\surd}"),
            '∞' => out.push_str("\\ensuremath{\\infty}"),
            '–' => out.push_str("--"),
            '—' => out.push_str("---"),
            '−' => out.push_str("\\ensuremath{-}"),
            '′' => out.push_str("\\ensuremath{{}^{\\prime}}"),
            '⁰' => out.push_str("\\ensuremath{{}^{0}}"),
            '¹' => out.push_str("\\ensuremath{{}^{1}}"),
            '²' => out.push_str("\\ensuremath{{}^{2}}"),
            '³' => out.push_str("\\ensuremath{{}^{3}}"),
            '⁻' => out.push_str("\\ensuremath{{}^{-}}"),
            '⁺' => out.push_str("\\ensuremath{{}^{+}}"),
            c => out.push(c),
        }
    }
    out
}

/// Export an Analysis Note table in LaTeX (`booktabs` / optional `longtable` & `siunitx`) or Markdown.
///
/// - Stamps `lock.lock_sha256` directly into `\caption{...}` (LaTeX) or the table header (Markdown).
/// - Rounds cross sections and asymmetric uncertainties consistently (PDG/HEP 2-sig-fig rule).
/// - Shows optional columns (`Generator \sigma`, `$k$`, `BR`, `Filter eff.`) only when at least one
///   sample has a non-trivial value.
/// - Emits explicit numbered footnotes for every overridden sample (`override_reason`) and every
///   suppressed lint (`lock.payload.suppressed_lints`).
/// - Guarantees 1-to-1 coverage between every `\cite{...}` key and [`crate::export::export_bibtex`].
pub fn export_table(lock: &LockFile, opts: &LatexOptions) -> Result<String> {
    export_table_resolved(lock, None, opts)
}

/// Like [`export_table`], additionally evaluating deferred off-node grid samples when `registry` is provided.
pub fn export_table_resolved(
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: &LatexOptions,
) -> Result<String> {
    crate::ledger::verify_lock_hash(lock)?;
    let resolved = prepare_rows(lock, registry)?;

    // Group rows deterministically.
    let groups = group_rows(&resolved, opts.group_by);

    // Build ordered footnote list matching the exact rendered row order.
    let mut footnotes: Vec<String> = Vec::new();
    let mut row_marks: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut matched_sup_indices: BTreeSet<usize> = BTreeSet::new();

    for (_, rows) in &groups {
        for r in rows {
            let mut marks = Vec::new();
            if r.sample.overridden {
                let reason = r
                    .sample
                    .override_reason
                    .as_deref()
                    .unwrap_or("explicit cross-section override");
                let marker = footnote_marker(footnotes.len());
                footnotes.push(format!("Override for {}: {}", r.sample.name, reason));
                marks.push(marker);
            }
            for (idx, sup) in lock.payload.suppressed_lints.iter().enumerate() {
                if sup.sample == r.sample.name {
                    matched_sup_indices.insert(idx);
                    let marker = footnote_marker(footnotes.len());
                    footnotes.push(format!(
                        "Suppressed {} ({}) on {}: {}",
                        sup.code, sup.rule, sup.sample, sup.reason
                    ));
                    marks.push(marker);
                }
            }
            if !marks.is_empty() {
                row_marks.insert(r.sample.name.clone(), marks);
            }
        }
    }
    // Never drop any suppressed lint even if its sample name didn't match a rendered row.
    for (idx, sup) in lock.payload.suppressed_lints.iter().enumerate() {
        if !matched_sup_indices.contains(&idx) {
            footnotes.push(format!(
                "Suppressed {} ({}) on {}: {}",
                sup.code, sup.rule, sup.sample, sup.reason
            ));
        }
    }

    // Determine conditional columns across all rows.
    let cols = ColumnFlags {
        gen_sigma: resolved
            .iter()
            .any(|r| r.sample.generator_xsec_pb.is_some()),
        k_factor: resolved.iter().any(|r| {
            r.implied_k.is_some()
                || r.factors.as_ref().is_some_and(|f| {
                    (f.k_factor - 1.0).abs() > 1e-12 || (f.k_ew - 1.0).abs() > 1e-12
                })
        }),
        br: resolved.iter().any(|r| {
            r.factors
                .as_ref()
                .is_some_and(|f| (f.br - 1.0).abs() > 1e-12)
        }),
        filter_eff: resolved.iter().any(|r| {
            r.factors
                .as_ref()
                .is_some_and(|f| (f.filter_eff - 1.0).abs() > 1e-12)
        }),
    };

    // Determine display unit strategy (uniform header unit vs per-row unit label).
    let unit_layout = determine_unit_layout(&resolved, opts.units);

    match opts.format {
        LatexTableFormat::Latex => {
            let mut out = render_latex(
                lock,
                &groups,
                &row_marks,
                &footnotes,
                cols,
                unit_layout,
                opts,
            );
            if opts.provenance_appendix {
                append_latex_provenance_appendix(&mut out, lock, registry, &groups)?;
            }
            Ok(out)
        }
        LatexTableFormat::Markdown => {
            let mut out = render_markdown(
                lock,
                &groups,
                &row_marks,
                &footnotes,
                cols,
                unit_layout,
                opts,
            );
            if opts.provenance_appendix {
                append_markdown_provenance_appendix(&mut out, lock, registry, &groups)?;
            }
            Ok(out)
        }
    }
}

struct PreparedRow<'a> {
    sample: &'a LockedSample,
    xsec_pb: Option<f64>,
    factors: Option<LockedFactors>,
    unc_total: Option<AsymRel>,
    implied_k: Option<f64>,
    cite_keys: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct ColumnFlags {
    gen_sigma: bool,
    k_factor: bool,
    br: bool,
    filter_eff: bool,
}

impl ColumnFlags {
    fn total_columns(self) -> usize {
        5 + usize::from(self.gen_sigma)
            + usize::from(self.k_factor)
            + usize::from(self.br)
            + usize::from(self.filter_eff)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowUnit {
    Pb,
    Fb,
}

impl RowUnit {
    fn scale_from_pb(self) -> f64 {
        match self {
            Self::Pb => 1.0,
            Self::Fb => 1000.0,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Pb => "pb",
            Self::Fb => "fb",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct UnitLayout {
    header_unit: Option<RowUnit>,
    mode: LatexUnits,
}

impl UnitLayout {
    fn unit_for(&self, xsec_pb: f64) -> RowUnit {
        if let Some(u) = self.header_unit {
            return u;
        }
        match self.mode {
            LatexUnits::Pb => RowUnit::Pb,
            LatexUnits::Fb => RowUnit::Fb,
            LatexUnits::Auto => {
                if xsec_pb.abs() < 1.0 {
                    RowUnit::Fb
                } else {
                    RowUnit::Pb
                }
            }
        }
    }

    fn show_per_row_unit(&self) -> bool {
        self.header_unit.is_none()
    }
}

fn determine_unit_layout(rows: &[PreparedRow<'_>], mode: LatexUnits) -> UnitLayout {
    match mode {
        LatexUnits::Pb => UnitLayout {
            header_unit: Some(RowUnit::Pb),
            mode,
        },
        LatexUnits::Fb => UnitLayout {
            header_unit: Some(RowUnit::Fb),
            mode,
        },
        LatexUnits::Auto => {
            let mut saw_pb = false;
            let mut saw_fb = false;
            for r in rows {
                if let Some(xs) = r.xsec_pb.or(r.sample.generator_xsec_pb) {
                    if xs.abs() < 1.0 {
                        saw_fb = true;
                    } else {
                        saw_pb = true;
                    }
                }
            }
            let header_unit = match (saw_pb, saw_fb) {
                (true, true) => None,
                (false, true) => Some(RowUnit::Fb),
                _ => Some(RowUnit::Pb),
            };
            UnitLayout { header_unit, mode }
        }
    }
}

fn prepare_rows<'a>(
    lock: &'a LockFile,
    registry: Option<&PackRegistry>,
) -> Result<Vec<PreparedRow<'a>>> {
    if let Some(reg) = registry {
        lock.verify_lock_packs(reg)?;
    }
    let mut out = Vec::with_capacity(lock.payload.samples.len());
    for sample in lock.payload.samples.values() {
        let (xsec_pb, factors, eval_unc, implied_k) = if let Some(xs) = sample.xsec_pb {
            let fac = if sample.overridden {
                None
            } else {
                sample.factors.clone()
            };
            (Some(xs), fac, None, sample.implied_k)
        } else if !sample.overridden {
            if let Some(reg) = registry {
                if let Some(resolved) = resolve_off_node_sample(sample, reg)? {
                    (
                        Some(resolved.xsec_pb),
                        Some(resolved.factors),
                        resolved.unc,
                        resolved.implied_k,
                    )
                } else {
                    (None, sample.factors.clone(), None, sample.implied_k)
                }
            } else {
                (None, sample.factors.clone(), None, sample.implied_k)
            }
        } else {
            (None, None, None, sample.implied_k)
        };

        let unc_total = match sample.unc.as_ref().or(eval_unc.as_ref()) {
            Some(u) => Some(u.total()?),
            None => None,
        };

        let mut cite_set = BTreeSet::new();
        for r in &sample.refs {
            if !r.trim().is_empty() {
                cite_set.insert(bibtex_cite_key(r));
            }
        }
        let cite_keys: Vec<String> = cite_set.into_iter().collect();

        out.push(PreparedRow {
            sample,
            xsec_pb,
            factors,
            unc_total,
            implied_k,
            cite_keys,
        });
    }
    Ok(out)
}

fn group_rows<'a, 'b>(
    rows: &'b [PreparedRow<'a>],
    group_by: LatexGroupBy,
) -> Vec<(Option<String>, Vec<&'b PreparedRow<'a>>)> {
    match group_by {
        LatexGroupBy::None => vec![(None, rows.iter().collect())],
        LatexGroupBy::Era => {
            let mut map: BTreeMap<String, Vec<&'b PreparedRow<'a>>> = BTreeMap::new();
            for r in rows {
                let key =
                    r.sample.campaign.clone().unwrap_or_else(|| {
                        format!("{} TeV", f64::from(r.sample.sqrt_s_gev) / 1000.0)
                    });
                map.entry(key).or_default().push(r);
            }
            map.into_iter().map(|(k, v)| (Some(k), v)).collect()
        }
        LatexGroupBy::Process => {
            let mut map: BTreeMap<String, Vec<&'b PreparedRow<'a>>> = BTreeMap::new();
            for r in rows {
                let key = r
                    .sample
                    .process
                    .clone()
                    .unwrap_or_else(|| "Generator-anchored".to_string());
                map.entry(key).or_default().push(r);
            }
            map.into_iter().map(|(k, v)| (Some(k), v)).collect()
        }
    }
}

fn render_latex(
    lock: &LockFile,
    groups: &[(Option<String>, Vec<&PreparedRow<'_>>)],
    row_marks: &BTreeMap<String, Vec<String>>,
    footnotes: &[String],
    cols: ColumnFlags,
    unit_layout: UnitLayout,
    opts: &LatexOptions,
) -> String {
    let mut out = String::new();
    let caption_text = opts
        .caption
        .as_deref()
        .unwrap_or("Cross sections for simulated samples");
    let caption_line = format!(
        "\\caption{{{} (lock SHA-256: \\texttt{{{}}}).}}",
        escape_latex(caption_text),
        lock.lock_sha256
    );

    // Column alignment spec: Sample (l), Process (l), sigma (r), [optional r...], Order (l), Citation (l).
    let mut col_spec = String::from("llr");
    if cols.gen_sigma {
        col_spec.push('r');
    }
    if cols.k_factor {
        col_spec.push('r');
    }
    if cols.br {
        col_spec.push('r');
    }
    if cols.filter_eff {
        col_spec.push('r');
    }
    col_spec.push_str("ll");

    let sigma_hdr = match unit_layout.header_unit {
        Some(u) => format!("$\\sigma$ [{}]", u.label()),
        None => "$\\sigma$".to_string(),
    };
    let gen_hdr = match unit_layout.header_unit {
        Some(u) => format!("Generator $\\sigma$ [{}]", u.label()),
        None => "Generator $\\sigma$".to_string(),
    };

    let mut headers = vec!["Sample".to_string(), "Process".to_string(), sigma_hdr];
    if cols.gen_sigma {
        headers.push(gen_hdr);
    }
    if cols.k_factor {
        headers.push("$k$".to_string());
    }
    if cols.br {
        headers.push("BR".to_string());
    }
    if cols.filter_eff {
        headers.push("Filter eff.".to_string());
    }
    headers.push("Order".to_string());
    headers.push("Citation".to_string());
    let header_row = format!("{} \\\\", headers.join(" & "));
    let ncols = cols.total_columns();

    if opts.longtable {
        let _ = writeln!(&mut out, "\\begin{{longtable}}{{{col_spec}}}");
        let _ = writeln!(&mut out, "{caption_line} \\\\");
        let _ = writeln!(&mut out, "\\toprule");
        let _ = writeln!(&mut out, "{header_row}");
        let _ = writeln!(&mut out, "\\midrule");
        let _ = writeln!(&mut out, "\\endfirsthead");
        let _ = writeln!(
            &mut out,
            "\\multicolumn{{{ncols}}}{{l}}{{\\textit{{(continued from previous page)}}}} \\\\"
        );
        let _ = writeln!(&mut out, "\\toprule");
        let _ = writeln!(&mut out, "{header_row}");
        let _ = writeln!(&mut out, "\\midrule");
        let _ = writeln!(&mut out, "\\endhead");
        let _ = writeln!(&mut out, "\\midrule");
        let _ = writeln!(
            &mut out,
            "\\multicolumn{{{ncols}}}{{r}}{{\\textit{{Continued on next page}}}} \\\\"
        );
        let _ = writeln!(&mut out, "\\endfoot");
        let _ = writeln!(&mut out, "\\bottomrule");
        for (idx, note) in footnotes.iter().enumerate() {
            let mark = footnote_marker(idx);
            let _ = writeln!(
                &mut out,
                "\\multicolumn{{{ncols}}}{{p{{0.92\\linewidth}}}}{{\\footnotesize\\textsuperscript{{{mark}}} {}}} \\\\",
                escape_latex(note)
            );
        }
        let _ = writeln!(&mut out, "\\endlastfoot");
    } else {
        let _ = writeln!(&mut out, "\\begin{{table}}[htbp]");
        let _ = writeln!(&mut out, "\\centering");
        let _ = writeln!(&mut out, "{caption_line}");
        let _ = writeln!(&mut out, "\\begin{{tabular}}{{{col_spec}}}");
        let _ = writeln!(&mut out, "\\toprule");
        let _ = writeln!(&mut out, "{header_row}");
        let _ = writeln!(&mut out, "\\midrule");
    }

    for (g_idx, (group_name, rows)) in groups.iter().enumerate() {
        if let Some(gname) = group_name {
            if g_idx > 0 {
                let _ = writeln!(&mut out, "\\midrule");
            }
            let _ = writeln!(
                &mut out,
                "\\multicolumn{{{ncols}}}{{l}}{{\\textbf{{{}}}}} \\\\",
                escape_latex(gname)
            );
        }
        for r in rows {
            let mut cells = Vec::with_capacity(ncols);

            // Sample name + optional footnote superscripts.
            let mut name_cell = escape_latex(&r.sample.name);
            if let Some(marks) = row_marks.get(&r.sample.name) {
                let _ = write!(&mut name_cell, "\\textsuperscript{{{}}}", marks.join(","));
            }
            cells.push(name_cell);

            // Process.
            let proc_cell = match &r.sample.process {
                Some(p) => escape_latex(p),
                None => "--".to_string(),
            };
            cells.push(proc_cell);

            // Cross section with consistently rounded uncertainty.
            let row_unit = r
                .xsec_pb
                .map(|xs| unit_layout.unit_for(xs))
                .unwrap_or(RowUnit::Pb);
            let xsec_cell = match r.xsec_pb {
                Some(xs_pb) => {
                    let val = xs_pb * row_unit.scale_from_pb();
                    let formatted =
                        format_xsec_latex(val, r.unc_total, opts.siunitx, opts.rounding);
                    if unit_layout.show_per_row_unit() {
                        format!("{formatted}\\,{}", row_unit.label())
                    } else {
                        formatted
                    }
                }
                None => "--".to_string(),
            };
            cells.push(xsec_cell);

            if cols.gen_sigma {
                let gen_cell = match r.sample.generator_xsec_pb {
                    Some(g_pb) => {
                        let g_unit = if r.xsec_pb.is_some() {
                            row_unit
                        } else {
                            unit_layout.unit_for(g_pb)
                        };
                        let val = g_pb * g_unit.scale_from_pb();
                        let num = format_scalar_latex(val, opts.siunitx);
                        if unit_layout.show_per_row_unit() {
                            format!("{num}\\,{}", g_unit.label())
                        } else {
                            num
                        }
                    }
                    None => "--".to_string(),
                };
                cells.push(gen_cell);
            }

            if cols.k_factor {
                let k_val = effective_k_value(r.implied_k, r.factors.as_ref());
                let k_cell = match k_val {
                    Some(k) => format_factor_latex(k, opts.siunitx),
                    None => "--".to_string(),
                };
                cells.push(k_cell);
            }

            if cols.br {
                let br_cell = match &r.factors {
                    Some(f) if (f.br - 1.0).abs() > 1e-12 => {
                        format_scalar_latex(f.br, opts.siunitx)
                    }
                    Some(_) => format_unity_latex(opts.siunitx),
                    None => "--".to_string(),
                };
                cells.push(br_cell);
            }

            if cols.filter_eff {
                let fe_cell = match &r.factors {
                    Some(f) if (f.filter_eff - 1.0).abs() > 1e-12 => {
                        format_scalar_latex(f.filter_eff, opts.siunitx)
                    }
                    Some(_) => format_unity_latex(opts.siunitx),
                    None => "--".to_string(),
                };
                cells.push(fe_cell);
            }

            let order_cell = match &r.sample.order {
                Some(o) => escape_latex(&o.label),
                None => "--".to_string(),
            };
            cells.push(order_cell);

            let cite_cell = if r.cite_keys.is_empty() {
                "--".to_string()
            } else {
                format!("\\cite{{{}}}", r.cite_keys.join(","))
            };
            cells.push(cite_cell);

            let _ = writeln!(&mut out, "{} \\\\", cells.join(" & "));
        }
    }

    if opts.longtable {
        let _ = writeln!(&mut out, "\\end{{longtable}}");
    } else {
        let _ = writeln!(&mut out, "\\bottomrule");
        let _ = writeln!(&mut out, "\\end{{tabular}}");
        if !footnotes.is_empty() {
            let _ = writeln!(&mut out, "\\begin{{flushleft}}");
            let _ = writeln!(&mut out, "\\footnotesize");
            for (idx, note) in footnotes.iter().enumerate() {
                let mark = footnote_marker(idx);
                let _ = writeln!(
                    &mut out,
                    "\\textsuperscript{{{mark}}} {} \\\\",
                    escape_latex(note)
                );
            }
            let _ = writeln!(&mut out, "\\end{{flushleft}}");
        }
        let _ = writeln!(&mut out, "\\end{{table}}");
    }

    out
}

fn render_markdown(
    lock: &LockFile,
    groups: &[(Option<String>, Vec<&PreparedRow<'_>>)],
    row_marks: &BTreeMap<String, Vec<String>>,
    footnotes: &[String],
    cols: ColumnFlags,
    unit_layout: UnitLayout,
    opts: &LatexOptions,
) -> String {
    let mut out = String::new();
    let caption_text = opts
        .caption
        .as_deref()
        .unwrap_or("Cross sections for simulated samples");
    let _ = writeln!(
        &mut out,
        "**{caption_text}** (lock SHA-256: `{}`)\n",
        lock.lock_sha256
    );

    let sigma_hdr = match unit_layout.header_unit {
        Some(u) => format!("sigma [{}]", u.label()),
        None => "sigma".to_string(),
    };
    let gen_hdr = match unit_layout.header_unit {
        Some(u) => format!("Generator sigma [{}]", u.label()),
        None => "Generator sigma".to_string(),
    };

    let mut headers = vec!["Sample".to_string(), "Process".to_string(), sigma_hdr];
    let mut aligns = vec!["---", "---", "---:"];
    if cols.gen_sigma {
        headers.push(gen_hdr);
        aligns.push("---:");
    }
    if cols.k_factor {
        headers.push("k".to_string());
        aligns.push("---:");
    }
    if cols.br {
        headers.push("BR".to_string());
        aligns.push("---:");
    }
    if cols.filter_eff {
        headers.push("Filter eff.".to_string());
        aligns.push("---:");
    }
    headers.push("Order".to_string());
    aligns.push("---");
    headers.push("Citation".to_string());
    aligns.push("---");

    let ncols = headers.len();
    let _ = writeln!(&mut out, "| {} |", headers.join(" | "));
    let _ = writeln!(&mut out, "| {} |", aligns.join(" | "));

    for (group_name, rows) in groups {
        if let Some(gname) = group_name {
            let mut gcells = vec![format!("**{}**", escape_md(gname))];
            gcells.resize(ncols, String::new());
            let _ = writeln!(&mut out, "| {} |", gcells.join(" | "));
        }
        for r in rows {
            let mut cells = Vec::with_capacity(ncols);

            let mut name_cell = escape_md(&r.sample.name);
            if let Some(marks) = row_marks.get(&r.sample.name) {
                let _ = write!(&mut name_cell, "<sup>{}</sup>", marks.join(","));
            }
            cells.push(name_cell);

            let proc_cell = match &r.sample.process {
                Some(p) => escape_md(p),
                None => "-".to_string(),
            };
            cells.push(proc_cell);

            let row_unit = r
                .xsec_pb
                .map(|xs| unit_layout.unit_for(xs))
                .unwrap_or(RowUnit::Pb);
            let xsec_cell = match r.xsec_pb {
                Some(xs_pb) => {
                    let val = xs_pb * row_unit.scale_from_pb();
                    let formatted = format_xsec_markdown(val, r.unc_total, opts.rounding);
                    if unit_layout.show_per_row_unit() {
                        format!("{formatted} {}", row_unit.label())
                    } else {
                        formatted
                    }
                }
                None => "-".to_string(),
            };
            cells.push(xsec_cell);

            if cols.gen_sigma {
                let gen_cell = match r.sample.generator_xsec_pb {
                    Some(g_pb) => {
                        let g_unit = if r.xsec_pb.is_some() {
                            row_unit
                        } else {
                            unit_layout.unit_for(g_pb)
                        };
                        let val = g_pb * g_unit.scale_from_pb();
                        let num = format_sig_figs(val, 4);
                        if unit_layout.show_per_row_unit() {
                            format!("{num} {}", g_unit.label())
                        } else {
                            num
                        }
                    }
                    None => "-".to_string(),
                };
                cells.push(gen_cell);
            }

            if cols.k_factor {
                let k_val = effective_k_value(r.implied_k, r.factors.as_ref());
                let k_cell = match k_val {
                    Some(k) => format!("{k:.3}"),
                    None => "-".to_string(),
                };
                cells.push(k_cell);
            }

            if cols.br {
                let br_cell = match &r.factors {
                    Some(f) if (f.br - 1.0).abs() > 1e-12 => format_sig_figs(f.br, 4),
                    Some(_) => "1".to_string(),
                    None => "-".to_string(),
                };
                cells.push(br_cell);
            }

            if cols.filter_eff {
                let fe_cell = match &r.factors {
                    Some(f) if (f.filter_eff - 1.0).abs() > 1e-12 => {
                        format_sig_figs(f.filter_eff, 4)
                    }
                    Some(_) => "1".to_string(),
                    None => "-".to_string(),
                };
                cells.push(fe_cell);
            }

            let order_cell = match &r.sample.order {
                Some(o) => escape_md(&o.label),
                None => "-".to_string(),
            };
            cells.push(order_cell);

            let cite_cell = if r.cite_keys.is_empty() {
                "-".to_string()
            } else {
                format!("[{}]", r.cite_keys.join(", "))
            };
            cells.push(cite_cell);

            let _ = writeln!(&mut out, "| {} |", cells.join(" | "));
        }
    }

    if !footnotes.is_empty() {
        out.push('\n');
        for (idx, note) in footnotes.iter().enumerate() {
            let mark = footnote_marker(idx);
            let _ = writeln!(&mut out, "<sup>{mark}</sup> {}  ", escape_md(note));
        }
    }

    out
}

fn append_latex_provenance_appendix(
    out: &mut String,
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    groups: &[(Option<String>, Vec<&PreparedRow<'_>>)],
) -> Result<()> {
    out.push('\n');
    let _ = writeln!(out, "\\subsection*{{Cross-Section Provenance Appendix}}");
    let _ = writeln!(
        out,
        "\\noindent Provenance derivations for lock SHA-256 \\texttt{{{}}}.",
        lock.lock_sha256
    );
    for (_, rows) in groups {
        for r in rows {
            let report = r.sample.explain(lock, registry)?;
            let block = report.render_latex_appendix_block();
            out.push('\n');
            if !block.contains("\\subsubsection") {
                let _ = writeln!(out, "\\subsubsection*{{{}}}", escape_latex(&r.sample.name));
            }
            out.push_str(block.trim_end());
            out.push('\n');
            if !r.cite_keys.is_empty() && !block.contains("\\cite{") {
                let _ = writeln!(
                    out,
                    "\\noindent Sources: \\cite{{{}}}.",
                    r.cite_keys.join(",")
                );
            }
        }
    }
    Ok(())
}

fn append_markdown_provenance_appendix(
    out: &mut String,
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    groups: &[(Option<String>, Vec<&PreparedRow<'_>>)],
) -> Result<()> {
    out.push('\n');
    let _ = writeln!(out, "### Cross-Section Provenance Appendix\n");
    let _ = writeln!(out, "Lock SHA-256: `{}`", lock.lock_sha256);
    for (_, rows) in groups {
        for r in rows {
            let report = r.sample.explain(lock, registry)?;
            let _ = writeln!(out, "\n#### {}\n", escape_md(&r.sample.name));
            let _ = writeln!(out, "```text");
            out.push_str(report.render_text().trim_end());
            out.push('\n');
            let _ = writeln!(out, "```");
            if !r.cite_keys.is_empty() {
                let _ = writeln!(out, "\nSources: [{}]", r.cite_keys.join(", "));
            }
        }
    }
    Ok(())
}

fn effective_k_value(implied_k: Option<f64>, factors: Option<&LockedFactors>) -> Option<f64> {
    if let Some(ik) = implied_k {
        return Some(ik);
    }
    factors.and_then(|f| {
        let prod = f.k_factor * f.k_ew;
        if (prod - 1.0).abs() > 1e-12 {
            Some(prod)
        } else {
            None
        }
    })
}

/// Consistently rounded representation of `val (+up / -down)`.
struct RoundedValue {
    central: String,
    up: Option<String>,
    down: Option<String>,
    sci_exp: Option<i32>,
}

/// Round `(val, abs_up, abs_down)` consistently according to `rounding`:
/// - [`LatexRounding::SigFig2`]: round the smaller positive uncertainty to 2 significant digits.
/// - [`LatexRounding::Pdg354`]: apply PDG Rule-354 on the 3 most significant digits `d3` of the
///   smaller positive uncertainty (`100..=354` -> 2 digits, `355..=949` -> 1 digit,
///   `950..=999` -> round up to 1000 keeping 2 digits).
///
/// The central value and both asymmetric uncertainty bounds are always formatted to that exact
/// same decimal place.
fn round_consistent(val: f64, unc: Option<AsymRel>, rounding: LatexRounding) -> RoundedValue {
    const MIN_DISPLAY_REL_UNC: f64 = 5.0e-13;

    let Some(rel) = unc else {
        return round_plain(val);
    };
    let eff_rel_up = if rel.up >= MIN_DISPLAY_REL_UNC {
        rel.up
    } else {
        0.0
    };
    let eff_rel_dn = if rel.down >= MIN_DISPLAY_REL_UNC {
        rel.down
    } else {
        0.0
    };
    let abs_up = val.abs() * eff_rel_up;
    let abs_dn = val.abs() * eff_rel_dn;
    if (!abs_up.is_finite() || !abs_dn.is_finite()) || (abs_up == 0.0 && abs_dn == 0.0) {
        return round_plain(val);
    }

    let u_min = match (abs_up > 0.0, abs_dn > 0.0) {
        (true, true) => abs_up.min(abs_dn),
        (true, false) => abs_up,
        (false, true) => abs_dn,
        (false, false) => return round_plain(val),
    };

    let use_sci = (val.abs() > 0.0 && (val.abs() >= 1.0e6 || val.abs() < 1.0e-3)) || u_min < 1.0e-4;
    let (mut sci_exp, scale) = if use_sci {
        let p = libm::floor(libm::log10(val.abs().max(u_min))) as i32;
        (Some(p), libm::pow(10.0, f64::from(-p)))
    } else {
        (None, 1.0)
    };

    let mut s_val = val * scale;
    let mut s_up = abs_up * scale;
    let mut s_dn = abs_dn * scale;
    let mut s_umin = u_min * scale;

    let compute_step_exp = |u: f64| -> i32 {
        match rounding {
            LatexRounding::SigFig2 => {
                let u_exp = libm::floor(libm::log10(u)) as i32;
                let initial_step_exp = (u_exp - 1).max(-12);
                let initial_step = libm::pow(10.0, f64::from(initial_step_exp));
                let r_u = normalize_zero(round_to_step(u, initial_step));
                if r_u > 0.0 {
                    let new_u_exp = libm::floor(libm::log10(r_u * (1.0 + 1e-12))) as i32;
                    if new_u_exp > u_exp {
                        return (new_u_exp - 1).max(-12);
                    }
                }
                initial_step_exp
            }
            LatexRounding::Pdg354 => {
                let mut u_exp = libm::floor(libm::log10(u)) as i32;
                let mut d3 = libm::floor(u * libm::pow(10.0, f64::from(2 - u_exp)) + 1e-9) as i32;
                if d3 < 100 {
                    u_exp -= 1;
                    d3 = libm::floor(u * libm::pow(10.0, f64::from(2 - u_exp)) + 1e-9) as i32;
                }
                if d3 <= 354 {
                    (u_exp - 1).max(-12)
                } else {
                    // Covers 355..=949 (1 sig fig -> step_exp = u_exp) and 950..=999 / carry
                    // (round up to 1000 in decade u_exp+1 keeping 2 sig figs -> step_exp = u_exp).
                    u_exp.max(-12)
                }
            }
        }
    };

    let mut step_exp = compute_step_exp(s_umin);
    let mut step = libm::pow(10.0, f64::from(step_exp));

    let mut r_val = normalize_zero(round_to_step(s_val, step));
    let mut r_up = normalize_zero(round_to_step(s_up, step));
    let mut r_dn = normalize_zero(round_to_step(s_dn, step));

    // Handle scientific-notation mantissa carry (e.g. 9.9996 -> 10.000 => 1.000 x 10^(p+1)).
    if let Some(p) = sci_exp {
        if r_val.abs() >= 10.0 - 1e-12 {
            sci_exp = Some(p + 1);
            s_val *= 0.1;
            s_up *= 0.1;
            s_dn *= 0.1;
            s_umin *= 0.1;
            step_exp = compute_step_exp(s_umin);
            step = libm::pow(10.0, f64::from(step_exp));
            r_val = normalize_zero(round_to_step(s_val, step));
            r_up = normalize_zero(round_to_step(s_up, step));
            r_dn = normalize_zero(round_to_step(s_dn, step));
        }
    }

    if r_up == 0.0 && r_dn == 0.0 {
        return round_plain(val);
    }

    let decimals = if step_exp < 0 {
        (-step_exp) as usize
    } else {
        0
    };

    RoundedValue {
        central: format!("{r_val:.decimals$}"),
        up: Some(format!("{r_up:.decimals$}")),
        down: Some(format!("{r_dn:.decimals$}")),
        sci_exp,
    }
}

fn round_plain(val: f64) -> RoundedValue {
    if !val.is_finite() {
        return RoundedValue {
            central: format!("{val}"),
            up: None,
            down: None,
            sci_exp: None,
        };
    }
    if val == 0.0 {
        return RoundedValue {
            central: "0".to_string(),
            up: None,
            down: None,
            sci_exp: None,
        };
    }
    let abs = val.abs();
    if !(1.0e-3..1.0e6).contains(&abs) {
        let mut p = libm::floor(libm::log10(abs)) as i32;
        let mut mant = val * libm::pow(10.0, f64::from(-p));
        let rounded_mant = normalize_zero(round_to_step(mant, 1e-3));
        if rounded_mant.abs() >= 10.0 - 1e-12 {
            p += 1;
            mant = val * libm::pow(10.0, f64::from(-p));
        }
        let final_mant = normalize_zero(round_to_step(mant, 1e-3));
        return RoundedValue {
            central: format!("{final_mant:.3}"),
            up: None,
            down: None,
            sci_exp: Some(p),
        };
    }
    RoundedValue {
        central: format_sig_figs(val, 4),
        up: None,
        down: None,
        sci_exp: None,
    }
}

fn format_xsec_latex(
    val: f64,
    unc: Option<AsymRel>,
    siunitx: bool,
    rounding: LatexRounding,
) -> String {
    let rv = round_consistent(val, unc, rounding);
    match (rv.up, rv.down, rv.sci_exp) {
        (Some(up), Some(dn), None) if up == dn => {
            if siunitx {
                format!("$\\num{{{}}} \\pm \\num{{{}}}$", rv.central, up)
            } else {
                format!("${} \\pm {}$", rv.central, up)
            }
        }
        (Some(up), Some(dn), Some(p)) if up == dn => {
            if siunitx {
                format!(
                    "$(\\num{{{}}} \\pm \\num{{{}}}) \\times 10^{{{p}}}$",
                    rv.central, up
                )
            } else {
                format!("$({} \\pm {}) \\times 10^{{{p}}}$", rv.central, up)
            }
        }
        (Some(up), Some(dn), None) => {
            if siunitx {
                format!(
                    "$\\num{{{}}}^{{+\\num{{{}}}}}_{{-\\num{{{}}}}}$",
                    rv.central, up, dn
                )
            } else {
                format!("${}^{{+{}}}_{{-{}}}$", rv.central, up, dn)
            }
        }
        (Some(up), Some(dn), Some(p)) => {
            if siunitx {
                format!(
                    "$(\\num{{{}}}^{{+\\num{{{}}}}}_{{-\\num{{{}}}}}) \\times 10^{{{p}}}$",
                    rv.central, up, dn
                )
            } else {
                format!(
                    "$({}^{{+{}}}_{{-{}}}) \\times 10^{{{p}}}$",
                    rv.central, up, dn
                )
            }
        }
        (_, _, Some(p)) => {
            if siunitx {
                format!("\\num{{{}e{p}}}", rv.central)
            } else {
                format!("${} \\times 10^{{{p}}}$", rv.central)
            }
        }
        (_, _, None) => {
            if siunitx {
                format!("\\num{{{}}}", rv.central)
            } else {
                format!("${}$", rv.central)
            }
        }
    }
}

fn format_xsec_markdown(val: f64, unc: Option<AsymRel>, rounding: LatexRounding) -> String {
    let rv = round_consistent(val, unc, rounding);
    match (rv.up, rv.down, rv.sci_exp) {
        (Some(up), Some(dn), None) if up == dn => format!("{} +/- {}", rv.central, up),
        (Some(up), Some(dn), Some(p)) if up == dn => {
            format!("({} +/- {}) x 10^{p}", rv.central, up)
        }
        (Some(up), Some(dn), None) => format!("{} +{up} / -{dn}", rv.central),
        (Some(up), Some(dn), Some(p)) => format!("({} +{up} / -{dn}) x 10^{p}", rv.central),
        (_, _, Some(p)) => format!("{} x 10^{p}", rv.central),
        (_, _, None) => rv.central,
    }
}

fn format_scalar_latex(val: f64, siunitx: bool) -> String {
    let rv = round_plain(val);
    match rv.sci_exp {
        Some(p) if siunitx => format!("\\num{{{}e{p}}}", rv.central),
        Some(p) => format!("${} \\times 10^{{{p}}}$", rv.central),
        None if siunitx => format!("\\num{{{}}}", rv.central),
        None => format!("${}$", rv.central),
    }
}

fn format_factor_latex(val: f64, siunitx: bool) -> String {
    if siunitx {
        format!("\\num{{{val:.3}}}")
    } else {
        format!("${val:.3}$")
    }
}

fn format_unity_latex(siunitx: bool) -> String {
    if siunitx {
        "\\num{1}".to_string()
    } else {
        "$1$".to_string()
    }
}

fn format_sig_figs(val: f64, sig_figs: i32) -> String {
    if !val.is_finite() {
        return format!("{val}");
    }
    if val == 0.0 {
        return "0".to_string();
    }
    let mut exp = libm::floor(libm::log10(val.abs())) as i32;
    let mut step = libm::pow(10.0, f64::from(exp - (sig_figs - 1)));
    let mut rounded = normalize_zero(round_to_step(val, step));
    if rounded != 0.0 {
        let new_exp = libm::floor(libm::log10(rounded.abs() * (1.0 + 1e-12))) as i32;
        if new_exp > exp {
            exp = new_exp;
            step = libm::pow(10.0, f64::from(exp - (sig_figs - 1)));
            rounded = normalize_zero(round_to_step(val, step));
        }
    }
    let decimals = (sig_figs - 1 - exp).clamp(0, 6) as usize;
    format!("{rounded:.decimals$}")
}

fn round_to_step(val: f64, step: f64) -> f64 {
    if step <= 0.0 || !step.is_finite() {
        return val;
    }
    libm::round(val / step) * step
}

fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

/// Convert zero-based footnote index to alphabetical marker (`a`, `b`, ..., `z`, `aa`, ...).
fn footnote_marker(mut idx: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = (idx % 26) as u8;
        chars.push((b'a' + rem) as char);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

fn escape_md(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('_', "\\_")
        .replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "bundled-packs")]
    use crate::export::bib::{cited_keys, export_bibtex};
    #[cfg(feature = "bundled-packs")]
    use crate::lock::{build_lock, LockOptions};
    use crate::lock::{LockPayload, LockedFactors};
    use crate::process::{Order, QcdOrder};
    #[cfg(feature = "bundled-packs")]
    use crate::sample::AnalysisManifest;
    use crate::unc::{TheoryUnc, TotalRule};

    #[test]
    fn escape_latex_handles_all_special_characters() {
        let raw = r"TT_to_2L2Nu & 50% #1 $x$ ~a ^b {c}\d";
        let esc = escape_latex(raw);
        assert_eq!(
            esc,
            r"TT\_to\_2L2Nu \& 50\% \#1 \$x\$ \textasciitilde{}a \textasciicircum{}b \{c\}\textbackslash{}d"
        );
    }

    #[test]
    fn consistent_asymmetric_and_symmetric_rounding() {
        let sf2 = LatexRounding::SigFig2;
        // Asymmetric: 52.17 with +5.6% (+2.92) / -7.4% (-3.86) -> 2 sig figs on 2.92 -> 1 decimal place.
        let asym = format_xsec_latex(52.17, Some(AsymRel::new(0.074, 0.056).unwrap()), false, sf2);
        assert_eq!(asym, "$52.2^{+2.9}_{-3.9}$");

        // Symmetric: 923.6 with +/- 4.37 -> 2 sig figs -> 1 decimal place.
        let sym = format_xsec_latex(
            923.6,
            Some(AsymRel::symmetric(4.37 / 923.6).unwrap()),
            false,
            sf2,
        );
        assert_eq!(sym, "$923.6 \\pm 4.4$");

        // siunitx mode for asymmetric and symmetric (compatible with BOTH siunitx v2 and v3!).
        let asym_si =
            format_xsec_latex(52.17, Some(AsymRel::new(0.074, 0.056).unwrap()), true, sf2);
        assert_eq!(asym_si, "$\\num{52.2}^{+\\num{2.9}}_{-\\num{3.9}}$");
        let sym_si = format_xsec_latex(
            923.6,
            Some(AsymRel::symmetric(4.37 / 923.6).unwrap()),
            true,
            sf2,
        );
        assert_eq!(sym_si, "$\\num{923.6} \\pm \\num{4.4}$");

        // Markdown formatting.
        let asym_md = format_xsec_markdown(52.17, Some(AsymRel::new(0.074, 0.056).unwrap()), sf2);
        assert_eq!(asym_md, "52.2 +2.9 / -3.9");
        let sym_md =
            format_xsec_markdown(923.6, Some(AsymRel::symmetric(4.37 / 923.6).unwrap()), sf2);
        assert_eq!(sym_md, "923.6 +/- 4.4");

        // [P-M5] siunitx scientific-notation symmetric error must NOT emit invalid `\num{a \pm b e-5}`.
        let sym_sci_si = format_xsec_latex(
            1.23e-5,
            Some(AsymRel::symmetric(0.15 / 1.23).unwrap()),
            true,
            sf2,
        );
        assert_eq!(
            sym_sci_si,
            "$(\\num{1.23} \\pm \\num{0.15}) \\times 10^{-5}$"
        );

        // [P-M5] Tiny relative uncertainty must NOT be clamped to 0.000000.
        let tiny_unc =
            format_xsec_latex(100.0, Some(AsymRel::symmetric(1e-7).unwrap()), false, sf2);
        assert_eq!(tiny_unc, "$(1.00000000 \\pm 0.00000010) \\times 10^{2}$");

        // [P-m2] Rounding carry on u_min keeps 2 sig figs (never 3 sig figs).
        let carry_1 = format_xsec_latex(
            50.0,
            Some(AsymRel::symmetric(0.996 / 50.0).unwrap()),
            false,
            sf2,
        );
        assert_eq!(carry_1, "$50.0 \\pm 1.0$");
        let carry_10 = format_xsec_latex(
            100.0,
            Some(AsymRel::symmetric(9.99 / 100.0).unwrap()),
            false,
            sf2,
        );
        assert_eq!(carry_10, "$100 \\pm 10$");

        // [P-m2] round_plain scientific mantissa carry normalizes 10.000e6 -> 1.000e7.
        let plain_carry = format_scalar_latex(9.9996e6, false);
        assert_eq!(plain_carry, "$1.000 \\times 10^{7}$");

        // [m5] format_sig_figs carry preserves exact sig figs (9.9996 -> "10.00", not "10.000").
        assert_eq!(format_sig_figs(9.9996, 4), "10.00");
        assert_eq!(format_sig_figs(99.996, 4), "100.0");
        assert_eq!(format_sig_figs(0.99996, 4), "1.000");

        // [m5] Ultra-tiny relative uncertainty (< 5e-13) falls back cleanly instead of 0.000000000000.
        let ultra_tiny =
            format_xsec_latex(100.0, Some(AsymRel::symmetric(1e-14).unwrap()), false, sf2);
        assert_eq!(ultra_tiny, "$100.0$");
        assert!(!ultra_tiny.contains("0.000000000000"));

        // [P-m4] Markdown escaping escapes underscores so sample names don't italicize.
        assert_eq!(escape_md("TT_2L2Nu_22EE"), "TT\\_2L2Nu\\_22EE");
    }

    #[test]
    fn pdg_rule_354_rounding_all_three_regimes_and_asymmetric() {
        let pdg = LatexRounding::Pdg354;

        // 100..=354 -> 2 sig figs
        assert_eq!(
            format_xsec_latex(
                1.2345,
                Some(AsymRel::symmetric(0.0354 / 1.2345).unwrap()),
                false,
                pdg
            ),
            "$1.235 \\pm 0.035$"
        );
        // 355..=949 -> 1 sig fig
        assert_eq!(
            format_xsec_latex(
                1.2345,
                Some(AsymRel::symmetric(0.0355 / 1.2345).unwrap()),
                false,
                pdg
            ),
            "$1.23 \\pm 0.04$"
        );
        assert_eq!(
            format_xsec_latex(
                923.6,
                Some(AsymRel::symmetric(4.37 / 923.6).unwrap()),
                false,
                pdg
            ),
            "$924 \\pm 4$"
        );
        assert_eq!(
            format_xsec_latex(
                1.2345,
                Some(AsymRel::symmetric(0.0949 / 1.2345).unwrap()),
                false,
                pdg
            ),
            "$1.23 \\pm 0.09$"
        );
        // 950..=999 -> round up to 1000 keeping 2 sig figs (0.96 -> 1.0, 0.097 -> 0.10)
        assert_eq!(
            format_xsec_latex(
                12.34,
                Some(AsymRel::symmetric(0.96 / 12.34).unwrap()),
                false,
                pdg
            ),
            "$12.3 \\pm 1.0$"
        );
        assert_eq!(
            format_xsec_latex(
                1.234,
                Some(AsymRel::symmetric(0.097 / 1.234).unwrap()),
                false,
                pdg
            ),
            "$1.23 \\pm 0.10$"
        );
        // Asymmetric bounds rounded to the exact same decimal place as u_min!
        assert_eq!(
            format_xsec_latex(
                52.17,
                Some(AsymRel::new(0.074, 0.056).unwrap()), // up=2.92 (d3=292 -> 2 figs), dn=3.86
                false,
                pdg
            ),
            "$52.2^{+2.9}_{-3.9}$"
        );
        assert_eq!(
            format_xsec_latex(
                100.0,
                Some(AsymRel::new(0.082, 0.046).unwrap()), // u_min=4.6 (d3=460 -> 1 fig -> integer)
                false,
                pdg
            ),
            "$100^{+5}_{-8}$"
        );
    }

    #[test]
    fn escape_latex_escapes_physics_unicode_safely() {
        let raw = "σ(pp → t̄/tt̄) ± Δ ≤ √s = 13.6 TeV (fb⁻¹), α_s ≈ 0.118, χ²–μ′";
        let esc = escape_latex(raw);
        assert!(esc.contains("\\ensuremath{\\sigma}"));
        assert!(esc.contains("\\ensuremath{\\to}"));
        assert!(esc.contains("\\ensuremath{\\pm}"));
        assert!(esc.contains("\\ensuremath{\\Delta}"));
        assert!(esc.contains("\\ensuremath{\\leq}"));
        assert!(esc.contains("\\ensuremath{\\surd}"));
        assert!(esc.contains("\\ensuremath{{}^{-}}\\ensuremath{{}^{1}}"));
        assert!(esc.contains("\\ensuremath{\\alpha}\\_s"));
        assert!(esc.contains("\\ensuremath{\\approx}"));
        assert!(esc.contains("\\ensuremath{\\bar{t}}/t\\ensuremath{\\bar{t}}"));
        assert!(!esc.contains('\u{0304}'));
        assert_eq!(escape_latex("\u{0304}"), "\\ensuremath{\\bar{}}");
        assert_eq!(escape_latex("ν\u{0304}"), "\\ensuremath{\\bar{\\nu}}");
        assert!(esc.contains(
            "\\ensuremath{\\chi}\\ensuremath{{}^{2}}--\\ensuremath{\\mu}\\ensuremath{{}^{\\prime}}"
        ));
    }

    #[test]
    fn conditional_columns_omitted_when_trivial_and_shown_when_nontrivial() {
        let make_simple_lock = |with_extras: bool| {
            let mut samples = BTreeMap::new();
            samples.insert(
                "TT_22EE".to_string(),
                LockedSample {
                    name: "TT_22EE".into(),
                    dataset: None,
                    campaign: Some("Summer22EE".into()),
                    sqrt_s_gev: 13600,
                    process: Some("lhc-top:ttbar@2022.07".into()),
                    order: Some(Order {
                        qcd: Some(QcdOrder::Nnlo),
                        resum: None,
                        ew: None,
                        approx: false,
                        label: "NNLO+NNLL".into(),
                    }),
                    exact_node: true,
                    signed: false,
                    params: BTreeMap::new(),
                    xsec_pb: Some(923.6),
                    generator_xsec_pb: if with_extras { Some(830.0) } else { None },
                    factors: Some(LockedFactors {
                        anchor_pb: 923.6,
                        br: if with_extras { 0.1086 } else { 1.0 },
                        filter_eff: if with_extras { 0.543 } else { 1.0 },
                        multiplicity: 1.0,
                        k_factor: 1.0,
                        k_ew: 1.0,
                    }),
                    deferred_recipe: None,
                    deferred_brackets: None,
                    terms: Vec::new(),
                    implied_k: if with_extras { Some(1.113) } else { None },
                    unc: Some(
                        TheoryUnc::new(
                            TotalRule::Given,
                            Some(AsymRel::new(0.05, 0.04).unwrap()),
                            BTreeMap::new(),
                        )
                        .unwrap(),
                    ),
                    overridden: false,
                    override_reason: None,
                    refs: vec!["Czakon:2013goa".into()],
                },
            );
            LockFile::from_payload(LockPayload {
                schema: "xsec-lock/0".into(),
                packs: BTreeMap::new(),
                samples,
                sources: BTreeMap::new(),
                suppressed_lints: Vec::new(),
            })
            .unwrap()
        };

        let plain_tex = export_table(&make_simple_lock(false), &LatexOptions::default()).unwrap();
        assert!(!plain_tex.contains("Generator $\\sigma$"));
        assert!(!plain_tex.contains(" & $k$ & "));
        assert!(!plain_tex.contains(" & BR & "));
        assert!(!plain_tex.contains("Filter eff."));

        let rich_tex = export_table(&make_simple_lock(true), &LatexOptions::default()).unwrap();
        assert!(rich_tex.contains("Generator $\\sigma$"));
        assert!(rich_tex.contains("$k$"));
        assert!(rich_tex.contains("BR"));
        assert!(rich_tex.contains("Filter eff."));
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn flagship_table_stamps_sha_footnotes_grouping_and_matches_bibtex_1_to_1() {
        let reg = crate::bundled_registry().unwrap();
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
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "WpH_125_22"
campaign = "Summer22"
process = "lhc-higgs-wg:wph"
params = { m_h = 125.0 }
allow_lints = [{ rule = "XS010", reason = "Signal sample without GenXSec log yet" }]

[[override]]
sample = "TT_2L2Nu_22EE"
set = { xsec_pb = 100.0 }
reason = "ARC requested fixed NNLO+NNLL anchor"
source = "ARC Review Note"
"#,
        )
        .unwrap();

        let res = build_lock(&manifest, &reg, LockOptions::default()).unwrap();
        let lock = &res.lock;

        // Test LaTeX with grouping by era, auto units (mixed pb + fb!), siunitx, and longtable.
        let opts = LatexOptions {
            format: LatexTableFormat::Latex,
            group_by: LatexGroupBy::Era,
            units: LatexUnits::Auto,
            siunitx: true,
            longtable: true,
            caption: Some("Run 3 signal & background samples (100% checked)".into()),
            ..LatexOptions::default()
        };
        let tex = export_table(lock, &opts).unwrap();

        // 1. Caption stamped with full lock_sha256 and escaped '&' and '%'.
        assert!(tex.contains(&lock.lock_sha256));
        assert!(tex.contains("signal \\& background samples (100\\% checked)"));
        // 2. longtable + siunitx present.
        assert!(tex.contains("\\begin{longtable}"));
        assert!(tex.contains("\\endlastfoot"));
        assert!(tex.contains("\\num{"));
        // 3. Era grouping headers present.
        assert!(tex.contains("\\textbf{Summer22}"));
        assert!(tex.contains("\\textbf{Summer22EE}"));
        // 4. Auto units: TT is 100 pb (pb), WpH is 0.8889 pb (< 1 pb -> fb!).
        assert!(tex.contains("\\,pb"));
        assert!(tex.contains("\\,fb"));
        // 5. Escaped underscores in sample names, NOT inside \cite{...}.
        assert!(tex.contains("TT\\_2L2Nu\\_22EE"));
        assert!(tex.contains("WpH\\_125\\_22"));
        // 6. Both override reason and suppressed lint appear as explicit footnotes!
        assert!(tex.contains("ARC requested fixed NNLO+NNLL anchor"));
        assert!(tex.contains("XS010"));
        assert!(tex.contains("Signal sample without GenXSec log yet"));
        assert!(tex.contains("\\textsuperscript{a}"));
        assert!(tex.contains("\\textsuperscript{b}"));

        // 7. Verify EVERY \cite{...} key in the LaTeX output matches export_bibtex(lock) 1-to-1!
        let mut tex_cite_keys = BTreeSet::new();
        let mut rest = tex.as_str();
        while let Some(pos) = rest.find("\\cite{") {
            let after = &rest[pos + 6..];
            let end = after.find('}').expect("closing brace for \\cite");
            for key in after[..end].split(',') {
                tex_cite_keys.insert(key.trim().to_string());
            }
            rest = &after[end + 1..];
        }
        assert!(!tex_cite_keys.is_empty());
        assert_eq!(tex_cite_keys, cited_keys(lock));

        let bib = export_bibtex(lock);
        for key in &tex_cite_keys {
            assert!(
                bib.contains(&format!("{{{key},")),
                "BibTeX missing key '{key}' referenced in LaTeX table!\nBibTeX:\n{bib}"
            );
        }

        // 8. Test Markdown output + process grouping + fb units.
        let md_opts = LatexOptions {
            format: LatexTableFormat::Markdown,
            group_by: LatexGroupBy::Process,
            units: LatexUnits::Fb,
            siunitx: false,
            longtable: false,
            caption: None,
            ..LatexOptions::default()
        };
        let md = export_table(lock, &md_opts).unwrap();
        assert!(md.contains(&lock.lock_sha256));
        assert!(md.contains("sigma [fb]"));
        assert!(md.contains("**lhc-top:ttbar@2026.12**"));
        assert!(md.contains("<sup>a</sup>"));
        assert!(md.contains("ARC requested fixed NNLO+NNLL anchor"));
        assert!(md.contains(
            "[ARC_Review_Note, Ball:2022hsh, Czakon:2011xx, Czakon:2013goa, LHCTopWG:TtbarNNLO, PDG:2024]"
        ));

        // 9. Scientific notation check for ultra-small and ultra-large values.
        let sci_tex = format_xsec_latex(
            1.234e-5,
            Some(AsymRel::new(0.15, 0.12).unwrap()),
            false,
            LatexRounding::SigFig2,
        );
        assert!(sci_tex.contains("\\times 10^{-5}"));

        // 10. Era grouping falls back to sqrt_s when campaign is absent.
        let mut fallback_lock = lock.clone();
        for s in fallback_lock.payload.samples.values_mut() {
            s.campaign = None;
        }
        let fallback_lock = LockFile::from_payload(fallback_lock.payload).unwrap();
        let fb_tex = export_table(
            &fallback_lock,
            &LatexOptions {
                group_by: LatexGroupBy::Era,
                ..LatexOptions::default()
            },
        )
        .unwrap();
        assert!(fb_tex.contains("\\textbf{13.6 TeV}"));
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn provenance_appendix_emits_equations_tables_and_matches_bibtex_1_to_1() {
        let reg = crate::bundled_registry().unwrap();
        let manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L2Nu"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]

[[sample]]
name = "ggF_offnode"
campaign = "Summer22EE"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.045 }
"#,
        )
        .unwrap();
        let lock = build_lock(&manifest, &reg, LockOptions::default())
            .unwrap()
            .lock;

        let opts = LatexOptions::new()
            .with_siunitx(true)
            .with_rounding(LatexRounding::Pdg354)
            .with_provenance_appendix(true);
        let tex = export_table_resolved(&lock, Some(&reg), &opts).unwrap();

        assert!(tex.contains("\\subsection*{Cross-Section Provenance Appendix}"));
        assert!(tex.contains("\\begin{align*}"));
        assert!(tex.contains("\\begin{tabular}{lll}"));
        assert!(tex.contains("TT\\_2L2Nu"));
        assert!(tex.contains("ggF\\_offnode"));

        // Every \cite{...} key across BOTH main table and provenance appendix is in cited_keys(lock)!
        let mut tex_cite_keys = BTreeSet::new();
        let mut rest = tex.as_str();
        while let Some(pos) = rest.find("\\cite{") {
            let after = &rest[pos + 6..];
            let end = after.find('}').expect("closing brace for \\cite");
            for key in after[..end].split(',') {
                tex_cite_keys.insert(key.trim().to_string());
            }
            rest = &after[end + 1..];
        }
        assert_eq!(tex_cite_keys, cited_keys(&lock));

        // Markdown provenance appendix renders cleanly as well.
        let md_opts = LatexOptions::new()
            .with_format(LatexTableFormat::Markdown)
            .with_provenance_appendix(true);
        let md = export_table_resolved(&lock, Some(&reg), &md_opts).unwrap();
        assert!(md.contains("### Cross-Section Provenance Appendix"));
        assert!(md.contains("#### TT\\_2L2Nu"));
        assert!(md.contains("#### ggF\\_offnode"));
    }
}
