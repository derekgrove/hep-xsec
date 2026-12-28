//! Self-verifying explanation reports, rendered as text, LaTeX, or JSON.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use super::expr::Notation;
use super::{format_entry_label, Derivation, ProductFactor, ALGEBRAIC_REL_TOL};
use crate::error::Result;
use crate::export::bib::bibtex_cite_key;
use crate::export::latex::escape_latex;
use crate::lock::LockedPackRef;
use crate::pack::Pack;
use crate::process::{Process, SourceEntry};
use crate::unc::{ProcessSumResult, TheoryUnc, TotalRule};
use crate::units::XsecUnit;
use crate::util::{agrees_within, digest_prefix};

/// Structured uncertainty breakdown accompanying an [`ExplainReport`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UncDerivation {
    pub total_rule: TotalRule,
    pub total_down_rel: f64,
    pub total_up_rel: f64,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub components: BTreeMap<String, (f64, f64, Option<String>)>,
}

impl UncDerivation {
    pub fn from_theory_unc(unc: &TheoryUnc, notes: Vec<String>) -> Result<Self> {
        let total = unc.total()?;
        // Inserting a few entries directly is faster than `collect`, which sorts them in a `Vec` first.
        let mut components = BTreeMap::new();
        for (name, c) in &unc.components {
            components.insert(name.clone(), (c.down, c.up, c.correlation.clone()));
        }
        Ok(Self {
            total_rule: unc.total_rule,
            total_down_rel: total.down,
            total_up_rel: total.up,
            notes,
            components,
        })
    }
}

/// Complete, self-verifying provenance and mathematical explanation report.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainReport {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqrt_s_tev: Option<f64>,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<XsecUnit>,
    pub derivation: Derivation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc: Option<UncDerivation>,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_sha256: Option<String>,
    #[serde(default)]
    pub locked_packs: BTreeMap<String, LockedPackRef>,
    pub check_recomputed: f64,
    pub check_exact: bool,
}

#[derive(Serialize)]
struct ExplainReportJson<'a> {
    schema: &'static str,
    #[serde(flatten)]
    report: &'a ExplainReport,
}

impl ExplainReport {
    /// Construct an [`ExplainReport`], automatically running [`Derivation::recompute_value`]
    /// to verify internal consistency between leaf values and final value.
    #[allow(clippy::too_many_arguments)]
    pub fn from_derivation(
        title: impl Into<String>,
        sqrt_s_tev: Option<f64>,
        derivation: Derivation,
        unc: Option<UncDerivation>,
        sources: BTreeMap<String, SourceEntry>,
        lock_sha256: Option<String>,
        locked_packs: BTreeMap<String, LockedPackRef>,
    ) -> Result<Self> {
        let value = derivation.value();
        let check_recomputed = derivation.recompute_value()?;
        Ok(Self {
            title: title.into(),
            sqrt_s_tev,
            value,
            unit: derivation.unit(),
            derivation,
            unc,
            sources,
            lock_sha256,
            locked_packs,
            check_recomputed,
            check_exact: agrees_within(check_recomputed, value, ALGEBRAIC_REL_TOL),
        })
    }

    /// The report behind [`crate::PackRegistry::explain_process`].
    ///
    /// Shared with the Python bindings; not part of the stable API.
    #[doc(hidden)]
    pub fn for_process(
        pack: &Pack,
        process: &Process,
        derivation: Derivation,
        unc: &TheoryUnc,
    ) -> Result<Self> {
        Self::from_derivation(
            pack.pinned_ref(&process.id.slug),
            Some(process.sqrt_s.tev()),
            derivation,
            Some(UncDerivation::from_theory_unc(unc, Vec::new())?),
            pack.cited_source_map(&process.source, &process.method_refs),
            None,
            BTreeMap::new(),
        )
    }

    /// Build a verified [`ExplainReport`] directly from a [`crate::unc::ProcessSumResult`].
    pub fn from_process_sum(
        title: impl Into<String>,
        sqrt_s_tev: Option<f64>,
        sum: ProcessSumResult,
        sources: BTreeMap<String, SourceEntry>,
        lock_sha256: Option<String>,
        packs: BTreeMap<String, LockedPackRef>,
    ) -> Result<Self> {
        Self::from_derivation(
            title,
            sqrt_s_tev,
            sum.derivation,
            Some(sum.unc_derivation),
            sources,
            lock_sha256,
            packs,
        )
    }

    /// Render a human-readable plain-text audit explanation with equation, LaTeX line,
    /// aligned variable/value/origin table, uncertainty summary, recomputed check, and sources.
    pub fn render_text(&self) -> String {
        let mut out = String::with_capacity(1024);
        let _ = self.write_text(&mut out);
        out
    }

    fn write_text(&self, out: &mut String) -> fmt::Result {
        let energy = match self.sqrt_s_tev {
            Some(tev) => format!(" ({tev} TeV)"),
            None => String::new(),
        };
        let quantity = |value| Notation::Plain.quantity(value, self.unit);
        writeln!(out, "{}{energy} = {}", self.title, quantity(self.value))?;
        if let Some(sha) = &self.lock_sha256 {
            writeln!(out, "lock_sha256: {sha}")?;
        }

        for (lhs, rhs) in self.derivation.sub_equations(Notation::Plain) {
            writeln!(out, "sub-equation: {lhs} = {rhs}")?;
        }
        for (name, notation) in [("equation", Notation::Plain), ("LaTeX", Notation::Latex)] {
            let (lhs, rhs) = self.derivation.equation(notation);
            writeln!(out, "{name}: {lhs} = {rhs}")?;
        }

        let rows = self.derivation.variables();
        if !rows.is_empty() {
            let width = |header: &str, cell: fn(&Variable<'_>) -> usize| {
                let widest = rows.iter().map(cell).max();
                widest.unwrap_or(0).max(header.len())
            };
            let name_width = width("variable", |row| row.name.len());
            let value_width = width("value", |row| row.quantity.len());
            writeln!(
                out,
                "\n{:<name_width$}  {:<value_width$}  origin",
                "variable", "value"
            )?;
            let (name_rule, value_rule) = ("-".repeat(name_width), "-".repeat(value_width));
            writeln!(out, "{name_rule}  {value_rule}  ------")?;
            for row in &rows {
                writeln!(
                    out,
                    "{:<name_width$}  {:<value_width$}  {}",
                    row.name, row.quantity, row.origin
                )?;
            }
        }

        if let Some(unc) = &self.unc {
            writeln!(
                out,
                "\nuncertainty: +{:.2}% / -{:.2}% (total_rule={})",
                unc.total_up_rel * 100.0,
                unc.total_down_rel * 100.0,
                unc.total_rule.as_str()
            )?;
            for (name, (down, up, correlation)) in &unc.components {
                let (up, down) = (up * 100.0, down * 100.0);
                write!(out, "  - {name}: +{up:.2}% / -{down:.2}%")?;
                if let Some(correlation) = correlation {
                    write!(out, " [corr={correlation}]")?;
                }
                writeln!(out)?;
            }
            for note in &unc.notes {
                writeln!(out, "  note: {note}")?;
            }
        }

        let recomputed = self.check_recomputed;
        let denominator = self.value.abs().max(recomputed.abs()).max(1e-30);
        let rel_diff = (recomputed - self.value).abs() / denominator;
        let status = if !self.check_exact {
            "DRIFT"
        } else if recomputed == self.value {
            "EXACT"
        } else {
            "OK"
        };
        writeln!(
            out,
            "\ncheck: recomputed = {} ({status}, rel_diff={rel_diff:.2e})",
            quantity(recomputed)
        )?;
        self.write_sources(out)
    }

    fn write_sources(&self, out: &mut String) -> fmt::Result {
        let mut unlocated = BTreeSet::new();
        self.derivation.collect_unlocated_entries(&mut unlocated);
        if self.sources.is_empty() && unlocated.is_empty() && self.locked_packs.is_empty() {
            return Ok(());
        }
        writeln!(out, "\nsources:")?;
        for source in self.sources.values() {
            let mut details = Vec::new();
            details.extend(source.kind.map(|kind| format!("kind={}", kind.as_str())));
            details.extend(source.id_tags());
            details.extend(source.url.clone().or_else(|| source.see_also.clone()));
            for (name, detail) in [
                ("rev", &source.revision),
                ("accessed", &source.accessed),
                ("license", &source.license),
            ] {
                details.extend(detail.as_ref().map(|detail| format!("{name}={detail}")));
            }
            write!(out, "  - {}", source.key)?;
            if !details.is_empty() {
                write!(out, " ({})", details.join(", "))?;
            }
            writeln!(out)?;
        }
        for (pack, entry) in unlocated {
            writeln!(out, "  - {entry}: {}", missing_locator_note(pack))?;
        }
        for (key, pinned) in &self.locked_packs {
            writeln!(
                out,
                "  - pack {key} [license={}, sha256={}]",
                pinned.license,
                digest_prefix(&pinned.sha256, 12)
            )?;
        }
        Ok(())
    }

    /// Render a `pdflatex`-ready LaTeX derivation (`align*` equation block + `tabular` variable table).
    pub fn render_latex(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "% {}", self.title.replace('\n', " "));
        let _ = self.write_latex_derivation(&mut out);
        out
    }

    /// Render a `pdflatex`-ready LaTeX appendix subsection block (`\subsubsection*{...}` +
    /// `\begin{align*}` + `booktabs` wrapped `\begin{tabular}` + uncertainty summary + `\cite{...}` keys
    /// matching [`crate::export::bib::bibtex_cite_key`]) ready for embedding in
    /// `hep-xsec table --provenance-appendix`.
    pub fn render_latex_appendix_block(&self) -> String {
        let mut out = String::new();
        let _ = self.write_latex_appendix_block(&mut out);
        out
    }

    fn write_latex_appendix_block(&self, out: &mut String) -> fmt::Result {
        let energy = match self.sqrt_s_tev {
            Some(tev) => format!(" ({tev}~TeV)"),
            None => String::new(),
        };
        let title = escape_latex_wrappable(&self.title);
        writeln!(out, "\\subsubsection*{{{title}{energy}}}")?;
        self.write_latex_derivation(out)?;

        if let Some(unc) = &self.unc {
            writeln!(
                out,
                "\n\\noindent\\textbf{{Uncertainty:}} $+{:.2}\\% / -{:.2}\\%$ (\\texttt{{{}}}).",
                unc.total_up_rel * 100.0,
                unc.total_down_rel * 100.0,
                unc.total_rule.as_str()
            )?;
            if !unc.notes.is_empty() {
                let notes: Vec<String> = unc
                    .notes
                    .iter()
                    .map(|n| escape_latex_wrappable(n))
                    .collect();
                writeln!(out, "\\noindent\\textbf{{Notes:}} {}.", notes.join("; "))?;
            }
        }

        let pack_sources = self.sources.keys().filter(|key| !key.trim().is_empty());
        let mut cite_keys: BTreeSet<String> =
            pack_sources.map(|key| bibtex_cite_key(key)).collect();
        self.derivation.collect_manifest_cite_keys(&mut cite_keys);
        if !cite_keys.is_empty() {
            let keys = Vec::from_iter(cite_keys).join(",");
            writeln!(out, "\n\\noindent\\textbf{{References:}} \\cite{{{keys}}}.")?;
        }
        Ok(())
    }

    fn write_latex_derivation(&self, out: &mut String) -> fmt::Result {
        if let Some(sha) = &self.lock_sha256 {
            writeln!(out, "% lock_sha256: {sha}")?;
        }
        write_align_block(out, &self.derivation)?;
        let rows = self.derivation.variables();
        if rows.is_empty() {
            return Ok(());
        }
        writeln!(
            out,
            "\n\\noindent\\begin{{tabular}}{{@{{}}p{{0.29\\linewidth}}p{{0.20\\linewidth}}p{{0.41\\linewidth}}@{{}}}}"
        )?;
        writeln!(out, "\\toprule")?;
        writeln!(out, "Variable & Value & Origin \\\\")?;
        writeln!(out, "\\midrule")?;
        for row in &rows {
            let cells = [&row.name, &row.quantity, &row.origin]
                .map(|cell| format!("{{\\raggedright {}}}", escape_latex_wrappable(cell)));
            writeln!(out, "{} \\\\", cells.join(" & "))?;
        }
        writeln!(out, "\\bottomrule")?;
        writeln!(out, "\\end{{tabular}}")
    }

    /// Serialize this explanation report to pretty-printed JSON with `"schema": "xsec-explain/unstable"`.
    pub fn render_json(&self) -> Result<String> {
        let wrapped = ExplainReportJson {
            schema: "xsec-explain/unstable",
            report: self,
        };
        Ok(serde_json::to_string_pretty(&wrapped)?)
    }
}

/// One row in the variable provenance table: an input value and its bibliographic origin.
///
/// Shared with the Python bindings; not part of the stable API.
#[doc(hidden)]
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Variable<'a> {
    pub name: String,
    pub value: f64,
    pub unit: Option<Cow<'a, str>>,
    pub origin: String,
    pub source: Option<Cow<'a, str>>,
    pub locator: Option<&'a str>,
    pub printed: Option<&'a str>,
    /// The value and its unit, as shown in reports.
    quantity: String,
}

impl Variable<'_> {
    /// A row for the value of `node`, without a reference to where that value was published.
    fn new(name: String, node: &Derivation, origin: String) -> Self {
        Self {
            name,
            value: node.value(),
            unit: node.unit().map(|unit| unit.as_str().into()),
            origin,
            source: None,
            locator: None,
            printed: None,
            quantity: Notation::Plain.quantity(node.value(), node.unit()),
        }
    }
}

impl Derivation {
    /// Key of the source that the value was taken from; for a product, that of its anchor.
    #[doc(hidden)]
    pub fn primary_source(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::Transcribed { source_key, .. } => non_empty(source_key),
            Self::GeneratorAnchor { source, .. } | Self::Override { source, .. } => {
                non_empty(source)
            }
            Self::Imported { importer, file, .. } => Some(format!("{importer}:{file}").into()),
            Self::Literal { .. } => None,
            _ => self.first_of_children(Self::primary_source),
        }
    }

    /// Source locator (e.g. table or page) for this value; for a product, taken from its anchor.
    #[doc(hidden)]
    pub fn primary_locator(&self) -> Option<&str> {
        match self {
            Self::Transcribed { locator, .. } => locator.as_deref(),
            Self::Imported { location, .. } => Some(location),
            Self::GeneratorAnchor { .. } | Self::Literal { .. } => None,
            Self::Derived { note, .. } => self
                .first_of_children(Self::primary_locator)
                .or(note.as_deref()),
            _ => self.first_of_children(Self::primary_locator),
        }
    }

    /// The value as printed in its source, if it is a single published number.
    #[doc(hidden)]
    pub fn primary_printed(&self) -> Option<&str> {
        match self {
            Self::Transcribed { printed, .. } => printed.as_deref(),
            Self::UnitConversion { inner, .. } => inner.primary_printed(),
            _ => None,
        }
    }

    fn first_of_children<'a, T>(&'a self, find: fn(&'a Self) -> Option<T>) -> Option<T> {
        let anchor = match self {
            Self::Product { factors, .. } => factors.iter().find(|f| f.role == "anchor"),
            _ => None,
        };
        anchor
            .and_then(|factor| find(&factor.node))
            .or_else(|| self.children().into_iter().find_map(find))
    }

    /// The numbers this derivation starts from, in the order they appear.
    #[doc(hidden)]
    pub fn variables(&self) -> Vec<Variable<'_>> {
        let mut rows = Vec::new();
        self.collect_variables(&mut rows);
        rows
    }

    fn collect_variables<'a>(&'a self, rows: &mut Vec<Variable<'a>>) {
        let row = match self {
            Self::Transcribed {
                pack_id,
                edition,
                entry_id,
                coords,
                source_key,
                locator,
                printed,
                ..
            } => {
                let label = format_entry_label(pack_id, edition, entry_id);
                let name = format!("{label}{}", Notation::Plain.coordinates(coords));
                let printed_note = match printed {
                    Some(printed) => format!(" (printed: {printed})"),
                    None => String::new(),
                };
                let origin = match locator {
                    Some(locator) if source_key.is_empty() => format!("{locator}{printed_note}"),
                    Some(locator) => format!("{source_key}: {locator}{printed_note}"),
                    None if source_key.is_empty() => missing_locator_note(pack_id),
                    None => format!("{source_key} ({})", missing_locator_note(pack_id)),
                };
                Variable {
                    source: non_empty(source_key),
                    locator: locator.as_deref(),
                    printed: printed.as_deref(),
                    ..Variable::new(name, self, origin)
                }
            }
            Self::Derived {
                pack_id,
                edition,
                entry_id,
                op,
                factor,
                inputs,
                note,
                ..
            } if inputs.is_empty() => {
                let mut origin = format!("derived ({}) in {pack_id}@{edition}", op.as_str());
                if let Some(factor) = factor {
                    let _ = write!(origin, ", factor={factor}");
                }
                if let Some(note) = note {
                    let _ = write!(origin, ": {note}");
                }
                let name = format_entry_label(pack_id, edition, entry_id);
                Variable {
                    locator: note.as_deref(),
                    ..Variable::new(name, self, origin)
                }
            }
            Self::Derived { .. } | Self::Interpolated { .. } | Self::Sum { .. } => {
                for child in self.children() {
                    child.collect_variables(rows);
                }
                return;
            }
            Self::Product { factors, .. } => {
                for factor in factors {
                    factor.collect_variables(rows);
                }
                return;
            }
            Self::UnitConversion {
                from,
                to,
                factor,
                inner,
                ..
            } => {
                inner.collect_variables(rows);
                let origin = format!("exact SI unit conversion (1 {from} = {factor} {to})");
                Variable {
                    value: *factor,
                    unit: Some(format!("{to}/{from}").into()),
                    quantity: factor.to_string(),
                    ..Variable::new(format!("conv({from}->{to})"), self, origin)
                }
            }
            Self::GeneratorAnchor {
                sample,
                source,
                matching,
                includes,
                ..
            } => {
                let mut origin =
                    format!("generator anchor ({source}, matching={}", matching.as_str());
                if !includes.is_empty() {
                    let tags: Vec<String> = includes.iter().map(ToString::to_string).collect();
                    let _ = write!(origin, ", includes=[{}]", tags.join(", "));
                }
                origin.push(')');
                Variable {
                    source: Some(source.into()),
                    ..Variable::new(format!("sigma_gen({sample})"), self, origin)
                }
            }
            Self::Imported {
                pack_id,
                edition,
                entry_id,
                file,
                sha256,
                location,
                importer,
                transform,
                ..
            } => {
                let digest = digest_prefix(sha256, 12);
                let mut origin =
                    format!("imported via {importer} from {file} ({location}, sha256={digest})");
                if let Some(transform) = transform {
                    let _ = write!(origin, " [{transform}]");
                }
                let name = format_entry_label(pack_id, edition, entry_id);
                Variable {
                    source: self.primary_source(),
                    locator: Some(location),
                    ..Variable::new(name, self, origin)
                }
            }
            Self::Override {
                sample,
                reason,
                source,
                base,
                ..
            } => {
                let origin = format!("override ({source}): {reason}");
                rows.push(Variable {
                    source: Some(source.into()),
                    locator: Some(reason),
                    ..Variable::new(format!("override({sample})"), self, origin)
                });
                let Some(base) = base else { return };
                let origin = "underlying pre-override calculation".to_string();
                Variable {
                    source: base.primary_source(),
                    locator: base.primary_locator(),
                    printed: base.primary_printed(),
                    ..Variable::new(format!("base({sample}) [replaced]"), base, origin)
                }
            }
            Self::Literal {
                label,
                unit_label,
                note,
                ..
            } => {
                let origin = note.as_deref().unwrap_or("declared numeric input").into();
                Variable {
                    unit: unit_label.as_deref().map(Into::into),
                    locator: note.as_deref(),
                    quantity: self.equation(Notation::Plain).1,
                    ..Variable::new(label.clone(), self, origin)
                }
            }
        };
        rows.push(row);
    }

    /// Collects `(pack_id, entry_id)` for transcribed pack entries that lack a recorded locator.
    fn collect_unlocated_entries<'a>(&'a self, entries: &mut BTreeSet<(&'a str, &'a str)>) {
        if let Self::Transcribed {
            pack_id,
            entry_id,
            locator: None,
            ..
        } = self
        {
            if !pack_id.is_empty() {
                entries.insert((pack_id, entry_id));
            }
        }
        for child in self.children() {
            child.collect_unlocated_entries(entries);
        }
    }

    /// Citation keys of sources named in the manifest instead of in a pack.
    fn collect_manifest_cite_keys(&self, keys: &mut BTreeSet<String>) {
        let source = match self {
            Self::Override { source, .. } if source.trim() != "override" => source,
            Self::GeneratorAnchor { source, .. } if source.trim() != "generator" => source,
            Self::Transcribed {
                pack_id,
                source_key,
                ..
            } if pack_id.is_empty() => source_key,
            Self::Product { .. } | Self::Sum { .. } | Self::UnitConversion { .. } => {
                for child in self.children() {
                    child.collect_manifest_cite_keys(keys);
                }
                return;
            }
            _ => return,
        };
        if !source.trim().is_empty() {
            keys.insert(bibtex_cite_key(source.trim()));
        }
    }
}

impl ProductFactor {
    fn collect_variables<'a>(&'a self, rows: &mut Vec<Variable<'a>>) {
        match &self.node {
            // A factor written in the manifest rather than taken from a pack.
            Derivation::Transcribed {
                pack_id,
                source_key,
                locator,
                printed,
                ..
            } if pack_id.is_empty() && source_key.is_empty() => {
                let origin = match (locator, printed) {
                    (Some(locator), Some(printed)) => format!("{locator} (printed: {printed})"),
                    (Some(locator), None) => locator.clone(),
                    (None, _) => format!("manifest factor ({})", self.role),
                };
                rows.push(Variable {
                    locator: locator.as_deref(),
                    printed: printed.as_deref(),
                    ..Variable::new(self.label.clone(), &self.node, origin)
                });
            }
            node => node.collect_variables(rows),
        }
    }
}

fn non_empty(text: &str) -> Option<Cow<'_, str>> {
    (!text.is_empty()).then_some(Cow::Borrowed(text))
}

fn missing_locator_note(pack: &str) -> String {
    if pack.is_empty() {
        "locator: not recorded".to_string()
    } else {
        format!("locator: not recorded in pack '{pack}'")
    }
}

fn write_align_block(out: &mut String, derivation: &Derivation) -> fmt::Result {
    let mut equations = derivation.sub_equations(Notation::Latex);
    equations.push(derivation.equation(Notation::Latex));
    let mut lines = Vec::new();
    match equations.as_slice() {
        [(lhs, rhs)] if lhs.len() + rhs.len() <= 72 => lines.push(format!("{lhs} &= {rhs}")),
        _ => {
            for (lhs, rhs) in &equations {
                push_wrapped_equation(&mut lines, lhs, rhs);
            }
        }
    }
    writeln!(out, "\\begin{{align*}}")?;
    writeln!(out, "  {}", lines.join(" \\\\\n  "))?;
    writeln!(out, "\\end{{align*}}")
}

/// Break an equation at every ` = ` and ` \implies `, and put the parenthesized details of an
/// interpolation on a line of their own.
///
/// The column left of `&` stays empty, so the width of `align*` is that of its widest line rather
/// than of the widest left and right sides together, and fits the 345 pt of a default `article`.
fn push_wrapped_equation(lines: &mut Vec<String>, lhs: &str, rhs: &str) {
    push_wrapped_product(lines, "&", "&\\quad ", lhs, 68);
    for (idx, implication) in rhs.split(" \\implies ").enumerate() {
        let mut prefix = if idx == 0 {
            "&\\quad = "
        } else {
            "&\\quad \\implies "
        };
        for part in implication.split(" = ") {
            let details = part.find(" \\quad (").or_else(|| part.find(" \\;("));
            let (expr, details) = part.split_at(details.unwrap_or(part.len()));
            push_wrapped_product(lines, prefix, "&\\qquad ", expr.trim(), 72);
            if !details.is_empty() {
                let details = details.trim();
                let spacing = ["\\quad ", "\\;"];
                let stripped = spacing.iter().find_map(|s| details.strip_prefix(s));
                push_wrapped_details(lines, stripped.unwrap_or(details));
            }
            prefix = "&\\quad = ";
        }
    }
}

/// Break a long product between factors.
fn push_wrapped_product(
    lines: &mut Vec<String>,
    prefix: &str,
    continuation: &str,
    expr: &str,
    max_len: usize,
) {
    let mut line = String::from(prefix);
    if expr.len() <= max_len || expr.contains("\\left(") {
        line.push_str(expr);
    } else {
        for (idx, factor) in expr.split(" \\times ").enumerate() {
            if idx == 0 {
                line.push_str(factor);
            } else if line.len() + factor.len() + 8 > max_len {
                lines.push(line);
                line = format!("{continuation}\\times {factor}");
            } else {
                line.push_str(" \\times ");
                line.push_str(factor);
            }
        }
    }
    lines.push(line);
}

/// Break long interpolation details after the method name and before the last slope.
fn push_wrapped_details(lines: &mut Vec<String>, details: &str) {
    const METHOD_END: &str = ";\\;";
    let method_end = details
        .find(METHOD_END)
        .filter(|_| details.len() > 75)
        .map(|at| at + METHOD_END.len());
    let Some(method_end) = method_end else {
        lines.push(format!("&\\qquad {details}"));
        return;
    };
    let (method, parameters) = details.split_at(method_end);
    lines.push(format!("&\\qquad {method}"));
    let last_slope = parameters.find(",\\;d_1=").map(|at| at + ",\\;".len());
    let (head, tail) = parameters.split_at(last_slope.unwrap_or(parameters.len()));
    lines.push(format!("&\\qquad\\quad {head}"));
    if !tail.is_empty() {
        lines.push(format!("&\\qquad\\quad {tail}"));
    }
}

/// Escape LaTeX special characters AND insert `\allowbreak` break points inside long identifiers
/// and 64-hex SHA digests so wrapped `p{...}` columns never produce `Overfull \hbox` warnings.
fn escape_latex_wrappable(raw: &str) -> String {
    const BREAK: &str = "\\allowbreak{}";
    let mut out = String::with_capacity(raw.len() + 32);
    let mut rest = raw;
    while let Some(ch) = rest.chars().next() {
        let hex_len = rest
            .bytes()
            .take_while(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            .count();
        let (token, tail) = rest.split_at(hex_len.max(ch.len_utf8()));
        rest = tail;
        if hex_len >= 32 {
            let chunks: Vec<String> = (0..hex_len)
                .step_by(16)
                .map(|at| format!("\\texttt{{{}}}", &token[at..hex_len.min(at + 16)]))
                .collect();
            out.push_str(&chunks.join(BREAK));
        } else {
            out.push_str(&escape_latex(token));
            if matches!(ch, '_' | ':' | '@' | '/' | '(') {
                out.push_str(BREAK);
            }
        }
    }
    out
}
