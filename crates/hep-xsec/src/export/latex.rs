//! Analysis Note tables of locked cross sections, in LaTeX or Markdown.

mod escape;
mod number;
mod render;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub(super) use escape::escape_bibtex_value;
pub use escape::escape_latex;
use number::Number;

use super::bib::resolve_cite_key_map;
use super::samples::{unresolved_reason, verify_lock};
use crate::error::{Result, XsecError};
use crate::lint::SuppressedLint;
use crate::lock::{LockFile, LockedFactors, LockedSample, PackRegistry};
use crate::unc::AsymRel;
use crate::units::XsecUnit;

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
    verify_lock(lock, registry)?;
    let table = Table::new(lock, registry, opts)?;
    let mut out = match opts.format {
        LatexTableFormat::Latex => render::latex(&table, opts.siunitx, opts.longtable),
        LatexTableFormat::Markdown => render::markdown(&table),
    };
    if opts.provenance_appendix {
        out.push_str(&match opts.format {
            LatexTableFormat::Latex => render::latex_appendix(&table, registry)?,
            LatexTableFormat::Markdown => render::markdown_appendix(&table, registry)?,
        });
    }
    Ok(out)
}

/// A table whose numbers are rounded and whose footnotes are placed, ready to render.
struct Table<'a> {
    lock: &'a LockFile,
    caption: String,
    /// The columns between "Process" and "Order".
    numbers: Vec<NumberColumn>,
    /// Rows by group title, or one untitled group.
    groups: BTreeMap<Option<String>, Vec<TableRow<'a>>>,
    footnotes: Vec<String>,
}

/// A numeric column. The unit is in the header only when all rows share it.
enum NumberColumn {
    Sigma(Option<&'static str>),
    GeneratorSigma(Option<&'static str>),
    KFactor,
    BranchingRatio,
    FilterEff,
}

struct TableRow<'a> {
    sample: &'a LockedSample,
    /// Markers of the footnotes on this row.
    marks: Vec<String>,
    /// One entry per [`Table::numbers`] column; `None` where the sample has no such number.
    numbers: Vec<Option<Number>>,
    cite_keys: Vec<String>,
}

/// A sample with the values its row shows.
struct RowValues<'a> {
    sample: &'a LockedSample,
    xsec_pb: f64,
    unc: Option<AsymRel>,
    factors: Option<LockedFactors>,
    k_factor: Option<f64>,
}

impl<'a> RowValues<'a> {
    fn new(sample: &'a LockedSample, registry: Option<&PackRegistry>) -> Result<Self> {
        let Some(numbers) = sample.numbers(registry)? else {
            return Err(XsecError::InvalidLock(unresolved_reason(
                &sample.name,
                sample,
                registry,
                " (xsec_pb is absent); a PackRegistry is required to export a resolved table",
            )));
        };
        let factors = numbers.factors.map(Cow::into_owned);
        let k_factor = numbers.implied_k.or_else(|| {
            let product = factors
                .as_ref()
                .map(|factors| factors.k_factor * factors.k_ew);
            product.filter(|product| is_nontrivial(*product))
        });
        Ok(Self {
            sample,
            xsec_pb: numbers.xsec_pb,
            unc: numbers.unc.map(|unc| unc.total()).transpose()?,
            factors,
            k_factor,
        })
    }

    fn auto_unit(&self) -> XsecUnit {
        if self.xsec_pb.abs() < 1.0 {
            XsecUnit::Fb
        } else {
            XsecUnit::Pb
        }
    }
}

fn is_nontrivial(factor: f64) -> bool {
    (factor - 1.0).abs() > 1e-12
}

impl<'a> Table<'a> {
    fn new(
        lock: &'a LockFile,
        registry: Option<&PackRegistry>,
        opts: &LatexOptions,
    ) -> Result<Self> {
        let samples = lock.payload.samples.values();
        let rows: Vec<RowValues<'_>> = samples
            .map(|sample| RowValues::new(sample, registry))
            .collect::<Result<_>>()?;

        let shared_unit = match opts.units {
            LatexUnits::Pb => Some(XsecUnit::Pb),
            LatexUnits::Fb => Some(XsecUnit::Fb),
            LatexUnits::Auto => {
                let first = rows.first().map_or(XsecUnit::Pb, RowValues::auto_unit);
                let is_shared = rows.iter().all(|row| row.auto_unit() == first);
                is_shared.then_some(first)
            }
        };
        let numbers = number_columns(&rows, shared_unit.map(XsecUnit::as_str));
        let cite_keys = resolve_cite_key_map(lock);
        let mut groups: BTreeMap<Option<String>, Vec<TableRow<'a>>> = BTreeMap::new();
        for row in &rows {
            let sample = row.sample;
            let group =
                match opts.group_by {
                    LatexGroupBy::None => None,
                    LatexGroupBy::Era => Some(sample.campaign.clone().unwrap_or_else(|| {
                        format!("{} TeV", f64::from(sample.sqrt_s_gev) / 1000.0)
                    })),
                    LatexGroupBy::Process => {
                        let process = sample.process.clone();
                        Some(process.unwrap_or_else(|| "Generator-anchored".to_string()))
                    }
                };
            let cited = sample
                .refs
                .iter()
                .filter_map(|raw| cite_keys.get(raw.trim()));
            let cited: BTreeSet<&String> = cited.collect();
            groups.entry(group).or_default().push(TableRow {
                sample,
                marks: Vec::new(),
                numbers: row_numbers(row, &numbers, shared_unit, opts.rounding),
                cite_keys: cited.into_iter().cloned().collect(),
            });
        }
        let footnotes = place_footnotes(lock, groups.values_mut().flatten());
        let caption = opts.caption.as_deref();
        let caption = caption.unwrap_or("Cross sections for simulated samples");
        Ok(Self {
            lock,
            caption: Vec::from_iter(caption.split_whitespace()).join(" "),
            numbers,
            groups,
            footnotes,
        })
    }

    fn rows(&self) -> impl Iterator<Item = &TableRow<'a>> {
        self.groups.values().flatten()
    }

    /// The numeric columns plus sample, process, order, and citation.
    fn column_count(&self) -> usize {
        self.numbers.len() + 4
    }

    /// Rows, group titles, and footnotes: what decides whether the table fits on one page.
    fn visual_rows(&self) -> usize {
        self.rows().count() + self.groups.keys().flatten().count() + self.footnotes.len()
    }
}

/// The cross section, and the optional columns that at least one row has something to show in.
fn number_columns(rows: &[RowValues<'_>], unit: Option<&'static str>) -> Vec<NumberColumn> {
    let any_factor = |is_shown: fn(&LockedFactors) -> bool| {
        rows.iter()
            .any(|row| row.factors.as_ref().is_some_and(is_shown))
    };
    let mut columns = vec![NumberColumn::Sigma(unit)];
    if rows
        .iter()
        .any(|row| row.sample.generator_xsec_pb.is_some())
    {
        columns.push(NumberColumn::GeneratorSigma(unit));
    }
    if rows.iter().any(|row| row.k_factor.is_some())
        || any_factor(|factors| is_nontrivial(factors.k_factor) || is_nontrivial(factors.k_ew))
    {
        columns.push(NumberColumn::KFactor);
    }
    if any_factor(|factors| is_nontrivial(factors.br)) {
        columns.push(NumberColumn::BranchingRatio);
    }
    if any_factor(|factors| is_nontrivial(factors.filter_eff)) {
        columns.push(NumberColumn::FilterEff);
    }
    columns
}

fn row_numbers(
    row: &RowValues<'_>,
    columns: &[NumberColumn],
    shared_unit: Option<XsecUnit>,
    rounding: LatexRounding,
) -> Vec<Option<Number>> {
    let unit = shared_unit.unwrap_or_else(|| row.auto_unit());
    let per_pb = 1.0 / unit.to_pb_factor();
    let with_unit = |number: Number| Number {
        unit: shared_unit.is_none().then(|| unit.as_str()),
        ..number
    };
    let factors = row.factors.as_ref();
    let number = |column: &NumberColumn| match column {
        NumberColumn::Sigma(_) => {
            let sigma = Number::with_unc(row.xsec_pb * per_pb, row.unc, rounding);
            Some(with_unit(sigma))
        }
        NumberColumn::GeneratorSigma(_) => {
            let generator_pb = row.sample.generator_xsec_pb?;
            Some(with_unit(Number::exact(generator_pb * per_pb)))
        }
        NumberColumn::KFactor => row.k_factor.map(Number::factor),
        NumberColumn::BranchingRatio => factors.map(|factors| Number::ratio(factors.br)),
        NumberColumn::FilterEff => factors.map(|factors| Number::ratio(factors.filter_eff)),
    };
    columns.iter().map(number).collect()
}

/// Mark every overridden sample and suppressed lint on its row, in row order, and return the notes.
fn place_footnotes<'r, 'a: 'r>(
    lock: &LockFile,
    rows: impl Iterator<Item = &'r mut TableRow<'a>>,
) -> Vec<String> {
    let suppressed = &lock.payload.suppressed_lints;
    let mut unplaced = Vec::from_iter(suppressed);
    let mut footnotes = Vec::new();
    for row in rows {
        let sample = row.sample;
        let first = footnotes.len();
        if sample.overridden {
            let reason = sample.override_reason.as_deref();
            let reason = reason.unwrap_or("explicit cross-section override");
            footnotes.push(format!("Override for {}: {reason}", sample.name));
        }
        let own = suppressed.iter().filter(|lint| lint.sample == sample.name);
        footnotes.extend(own.map(suppressed_note));
        unplaced.retain(|lint| lint.sample != sample.name);
        row.marks = (first..footnotes.len()).map(footnote_marker).collect();
    }
    // A suppressed lint that names no row still gets its note.
    footnotes.extend(unplaced.into_iter().map(suppressed_note));
    footnotes
}

fn suppressed_note(lint: &SuppressedLint) -> String {
    format!(
        "Suppressed {} ({}) on {}: {}",
        lint.code, lint.rule, lint.sample, lint.reason
    )
}

/// Convert zero-based footnote index to alphabetical marker (`a`, `b`, ..., `z`, `aa`, ...).
fn footnote_marker(mut idx: usize) -> String {
    let mut marker = String::new();
    loop {
        marker.insert(0, char::from(b'a' + (idx % 26) as u8));
        if idx < 26 {
            return marker;
        }
        idx = idx / 26 - 1;
    }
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
    use escape::escape_md;
    use render::{latex_number, markdown_number};

    fn format_xsec_latex(
        val: f64,
        unc: Option<AsymRel>,
        siunitx: bool,
        rounding: LatexRounding,
    ) -> String {
        latex_number(&Number::with_unc(val, unc, rounding), siunitx)
    }

    fn format_xsec_markdown(val: f64, unc: Option<AsymRel>, rounding: LatexRounding) -> String {
        markdown_number(&Number::with_unc(val, unc, rounding))
    }

    fn format_scalar_latex(val: f64, siunitx: bool) -> String {
        latex_number(&Number::exact(val), siunitx)
    }

    fn format_scalar_markdown(val: f64) -> String {
        markdown_number(&Number::exact(val))
    }

    fn format_factor_latex(val: f64, siunitx: bool) -> String {
        latex_number(&Number::factor(val), siunitx)
    }

    fn format_factor_markdown(val: f64) -> String {
        markdown_number(&Number::factor(val))
    }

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

        // [M5] Plain values without uncertainty use shortest round-trip decimals (no 4-sig-fig truncation).
        assert_eq!(format_scalar_latex(61526.7, false), "$61526.7$");
        assert_eq!(format_scalar_latex(6345.99, false), "$6345.99$");
        assert_eq!(format_scalar_latex(831.76, false), "$831.76$");
        assert_eq!(format_scalar_latex(123456.789, false), "$123456.789$");
        assert_eq!(
            format_scalar_latex(9.9996e6, false),
            "$9.9996 \\times 10^{6}$"
        );
        assert_eq!(format_scalar_markdown(3.25e-5), "3.25 x 10^-5");
        assert_eq!(format_factor_latex(0.00045, false), "$0.00045$");
        assert_eq!(format_factor_markdown(0.00045), "0.00045");

        // [m5] Ultra-tiny relative uncertainty (< 5e-13) falls back cleanly instead of 0.000000000000.
        let ultra_tiny =
            format_xsec_latex(100.0, Some(AsymRel::symmetric(1e-14).unwrap()), false, sf2);
        assert_eq!(ultra_tiny, "$100$");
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
        // 950..=999 -> round up to 1000 keeping 2 sig figs (0.95 -> 1.0, 0.96 -> 1.0, 0.097 -> 0.10)
        assert_eq!(
            format_xsec_latex(1.0, Some(AsymRel::symmetric(0.95).unwrap()), false, pdg),
            "$1.0 \\pm 1.0$"
        );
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
        assert!(tex.contains("\\begin{tabular}{"));
        assert!(tex.contains("TT\\_"));
        assert!(tex.contains("ggF\\_"));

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
