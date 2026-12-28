//! Writes an assembled [`Table`] as LaTeX or Markdown.

use std::fmt::Write as _;

use super::escape::{escape_latex, escape_md};
use super::number::Number;
use super::{footnote_marker, NumberColumn, Table, TableRow};
use crate::error::Result;
use crate::lock::PackRegistry;
use crate::util::digest_prefix;

/// Lets lines break after an escaped underscore without changing the emitted `\_` tokens
/// (e.g. `TT\_2L2Nu\_22EE`).
const BREAKABLE_UNDERSCORE: &str =
    "\\let\\xsecOrigUs\\_\\renewcommand{\\_}{\\xsecOrigUs\\protect\\allowbreak{}}";

/// Text-column widths and font for a table with a given number of columns, compact enough that the
/// default `article` text width gives no `Overfull \hbox` above 10pt.
struct LatexLayout {
    sample: &'static str,
    process: &'static str,
    order: &'static str,
    citation: &'static str,
    font: &'static str,
    column_sep: &'static str,
}

impl LatexLayout {
    fn for_columns(columns: usize) -> Self {
        let (sample, process, order, citation, font, column_sep) = match columns {
            9.. => ("1.35", "1.35", "1.05", "0.85", "\\tiny", "1.2"),
            8 => ("1.45", "1.45", "1.15", "0.9", "\\scriptsize", "1.5"),
            6..=7 => ("1.75", "1.75", "1.3", "1.0", "\\scriptsize", "2.0"),
            _ => ("2.25", "2.35", "1.45", "1.2", "\\footnotesize", "3.0"),
        };
        Self {
            sample,
            process,
            order,
            citation,
            font,
            column_sep,
        }
    }
}

pub(super) fn latex(table: &Table<'_>, siunitx: bool, force_longtable: bool) -> String {
    let columns = table.column_count();
    let layout = LatexLayout::for_columns(columns);
    let headers = table.numbers.iter().map(|column| {
        let (title, unit, min_columns_to_stack) = match column {
            NumberColumn::Sigma(unit) => ("$\\sigma$", *unit, 8),
            NumberColumn::GeneratorSigma(unit) => ("Generator $\\sigma$", *unit, 7),
            NumberColumn::KFactor => return "$k$".to_string(),
            NumberColumn::BranchingRatio => return "BR".to_string(),
            NumberColumn::FilterEff => return "Filter eff.".to_string(),
        };
        match unit {
            Some(unit) if columns >= min_columns_to_stack => {
                format!("\\shortstack[r]{{{title}\\\\{{[{unit}]}} }}")
            }
            Some(unit) => format!("{title} [{unit}]"),
            None => title.to_string(),
        }
    });
    let headers: Vec<String> = headers.collect();
    let header_rows = format!(
        "\\toprule\nSample & Process & {} & Order & Citation \\\\\n\\midrule\n",
        headers.join(" & ")
    );
    let column_spec = format!(
        "p{{{}cm}}p{{{}cm}}{}p{{{}cm}}p{{{}cm}}",
        layout.sample,
        layout.process,
        "r".repeat(headers.len()),
        layout.order,
        layout.citation
    );
    let setup = format!(
        "{}\\setlength{{\\tabcolsep}}{{{}pt}}{BREAKABLE_UNDERSCORE}",
        layout.font, layout.column_sep
    );
    let caption = format!(
        "\\caption{{{} (lock SHA-256: \\texttt{{{}}}).}}",
        escape_latex(&table.caption),
        digest_prefix(&table.lock.lock_sha256, 12)
    );
    let lock_comment = format!("% lock_sha256: {}", table.lock.lock_sha256);
    let footnotes = table.footnotes.iter().enumerate().map(|(idx, note)| {
        let mark = footnote_marker(idx);
        format!("\\textsuperscript{{{mark}}} {}", escape_latex(note))
    });

    let mut out =
        String::from("% Requires: \\usepackage{amsmath,booktabs,siunitx,longtable,url}\n");
    // A `table` float cannot break across pages, so tall tables become a `longtable`.
    let is_long = force_longtable || table.visual_rows() > 12;
    if is_long {
        let _ = write!(
            out,
            "{{{setup}\n\\begin{{longtable}}{{{column_spec}}}\n{caption} \\\\ {lock_comment}\n\
             {header_rows}\\endfirsthead\n\
             \\multicolumn{{{columns}}}{{l}}{{\\textit{{(continued from previous page)}}}} \\\\\n\
             {header_rows}\\endhead\n\\midrule\n\
             \\multicolumn{{{columns}}}{{r}}{{\\textit{{Continued on next page}}}} \\\\\n\
             \\endfoot\n\\bottomrule\n"
        );
        for note in footnotes.clone() {
            let _ = writeln!(out, "\\multicolumn{{{columns}}}{{p{{0.94\\textwidth}}}}{{\\raggedright\\footnotesize{note}}} \\\\");
        }
        out.push_str("\\endlastfoot\n");
    } else {
        let _ = write!(
            out,
            "\\begin{{table}}[htbp]\n\\centering\n{caption} {lock_comment}\n{setup}\n\
             \\begin{{tabular}}{{{column_spec}}}\n{header_rows}"
        );
    }

    for (idx, (title, rows)) in table.groups.iter().enumerate() {
        if let Some(title) = title {
            if idx > 0 {
                out.push_str("\\midrule\n");
            }
            let title = escape_latex(title);
            let _ = writeln!(
                out,
                "\\multicolumn{{{columns}}}{{l}}{{\\textbf{{{title}}}}} \\\\"
            );
        }
        for row in rows {
            let _ = writeln!(out, "{} \\\\", latex_cells(row, siunitx).join(" & "));
        }
    }

    if is_long {
        out.push_str("\\end{longtable}\n}\n");
    } else {
        out.push_str("\\bottomrule\n\\end{tabular}\n");
        if !table.footnotes.is_empty() {
            out.push_str("\\begin{flushleft}\n\\footnotesize\n");
            for note in footnotes {
                let _ = writeln!(out, "{note} \\\\");
            }
            out.push_str("\\end{flushleft}\n");
        }
        out.push_str("\\end{table}\n");
    }
    out
}

fn latex_cells(row: &TableRow<'_>, siunitx: bool) -> Vec<String> {
    let missing = || "--".to_string();
    let mut name = format!("\\raggedright {}", escape_latex(&row.sample.name));
    if !row.marks.is_empty() {
        let _ = write!(name, "\\textsuperscript{{{}}}", row.marks.join(","));
    }
    let process = row.sample.process.as_deref().map(|process| {
        let process = break_after(&escape_latex(process), &[':', '@', '-']);
        format!("\\raggedright {process}")
    });
    let order = row.sample.order.as_ref().map(|order| {
        let label = break_after(&escape_latex(&order.label), &['+', '/']);
        format!("\\raggedright {label}")
    });
    let mut cells = vec![name, process.unwrap_or_else(missing)];
    cells.extend(row.numbers.iter().map(|number| match number {
        Some(number) => latex_number(number, siunitx),
        None => missing(),
    }));
    cells.push(order.unwrap_or_else(missing));
    cells.push(if row.cite_keys.is_empty() {
        missing()
    } else {
        format!("{{\\sloppy\\cite{{{}}}}}", row.cite_keys.join(","))
    });
    cells
}

/// Allow a line break after each of `marks`.
fn break_after(escaped: &str, marks: &[char]) -> String {
    let mut out = String::with_capacity(escaped.len());
    for ch in escaped.chars() {
        out.push(ch);
        if marks.contains(&ch) {
            out.push_str("\\allowbreak{}");
        }
    }
    out
}

pub(super) fn latex_number(number: &Number, siunitx: bool) -> String {
    let num = |digits: &str| {
        if siunitx {
            format!("\\num{{{digits}}}")
        } else {
            digits.to_string()
        }
    };
    let central = &number.central;
    let mut text = match (&number.unc, number.exponent) {
        (None, None) if siunitx => num(central),
        (None, Some(exponent)) if siunitx => num(&format!("{central}e{exponent}")),
        (None, None) => format!("${central}$"),
        (None, Some(exponent)) => format!("${central} \\times 10^{{{exponent}}}$"),
        (Some((up, down)), exponent) => {
            let value = if up == down {
                format!("{} \\pm {}", num(central), num(up))
            } else {
                format!("{}^{{+{}}}_{{-{}}}", num(central), num(up), num(down))
            };
            match exponent {
                Some(exponent) => format!("$({value}) \\times 10^{{{exponent}}}$"),
                None => format!("${value}$"),
            }
        }
    };
    if let Some(unit) = number.unit {
        let _ = write!(text, "\\,{unit}");
    }
    text
}

pub(super) fn markdown(table: &Table<'_>) -> String {
    let headers = table.numbers.iter().map(|column| {
        let (title, unit) = match column {
            NumberColumn::Sigma(unit) => ("sigma", *unit),
            NumberColumn::GeneratorSigma(unit) => ("Generator sigma", *unit),
            NumberColumn::KFactor => ("k", None),
            NumberColumn::BranchingRatio => ("BR", None),
            NumberColumn::FilterEff => ("Filter eff.", None),
        };
        match unit {
            Some(unit) => format!("{title} [{unit}]"),
            None => title.to_string(),
        }
    });
    let headers: Vec<String> = headers.collect();
    let mut out = format!(
        "**{}** (lock SHA-256: `{}`)\n\n| Sample | Process | {} | Order | Citation |\n| --- | --- |{} --- | --- |\n",
        table.caption,
        table.lock.lock_sha256,
        headers.join(" | "),
        " ---: |".repeat(headers.len())
    );
    for (title, rows) in &table.groups {
        if let Some(title) = title {
            let empty_cells = "|  ".repeat(table.column_count() - 1);
            let _ = writeln!(out, "| **{}** {empty_cells}|", escape_md(title));
        }
        for row in rows {
            let _ = writeln!(out, "| {} |", markdown_cells(row).join(" | "));
        }
    }
    if !table.footnotes.is_empty() {
        out.push('\n');
    }
    for (idx, note) in table.footnotes.iter().enumerate() {
        let _ = writeln!(
            out,
            "<sup>{}</sup> {}  ",
            footnote_marker(idx),
            escape_md(note)
        );
    }
    out
}

fn markdown_cells(row: &TableRow<'_>) -> Vec<String> {
    let missing = || "-".to_string();
    let mut name = escape_md(&row.sample.name);
    if !row.marks.is_empty() {
        let _ = write!(name, "<sup>{}</sup>", row.marks.join(","));
    }
    let process = row.sample.process.as_deref().map(escape_md);
    let order = row
        .sample
        .order
        .as_ref()
        .map(|order| escape_md(&order.label));
    let mut cells = vec![name, process.unwrap_or_else(missing)];
    let numbers = row.numbers.iter();
    cells.extend(numbers.map(|number| number.as_ref().map_or_else(missing, markdown_number)));
    cells.push(order.unwrap_or_else(missing));
    cells.push(if row.cite_keys.is_empty() {
        missing()
    } else {
        format!("[{}]", row.cite_keys.join(", "))
    });
    cells
}

pub(super) fn markdown_number(number: &Number) -> String {
    let central = &number.central;
    let mut text = match &number.unc {
        None => central.clone(),
        Some((up, down)) if up == down => format!("{central} +/- {up}"),
        Some((up, down)) => format!("{central} +{up} / -{down}"),
    };
    if let Some(exponent) = number.exponent {
        if number.unc.is_some() {
            text = format!("({text})");
        }
        let _ = write!(text, " x 10^{exponent}");
    }
    if let Some(unit) = number.unit {
        let _ = write!(text, " {unit}");
    }
    text
}

pub(super) fn latex_appendix(table: &Table<'_>, registry: Option<&PackRegistry>) -> Result<String> {
    let sha_chunks: Vec<String> = table
        .lock
        .lock_sha256
        .as_bytes()
        .chunks(16)
        .filter_map(|chunk| std::str::from_utf8(chunk).ok())
        .map(|chunk| format!("\\texttt{{{chunk}}}"))
        .collect();
    let mut out = format!(
        "\n\\subsection*{{Cross-Section Provenance Appendix}}\n\
         \\noindent Provenance derivations for lock SHA-256 {}.\n",
        sha_chunks.join("\\allowbreak")
    );
    for row in table.rows() {
        let report = row.sample.explain(table.lock, registry)?;
        let block = report.render_latex_appendix_block();
        out.push('\n');
        if !block.contains("\\subsubsection") {
            let name = escape_latex(&row.sample.name);
            let _ = writeln!(out, "\\subsubsection*{{{name}}}");
        }
        let _ = writeln!(out, "{}", block.trim_end());
        if !row.cite_keys.is_empty() && !block.contains("\\cite{") {
            let keys = row.cite_keys.join(",");
            let _ = writeln!(out, "\\noindent Sources: \\cite{{{keys}}}.");
        }
    }
    Ok(out)
}

pub(super) fn markdown_appendix(
    table: &Table<'_>,
    registry: Option<&PackRegistry>,
) -> Result<String> {
    let mut out = format!(
        "\n### Cross-Section Provenance Appendix\n\nLock SHA-256: `{}`\n",
        table.lock.lock_sha256
    );
    for row in table.rows() {
        let report = row.sample.explain(table.lock, registry)?;
        let _ = writeln!(
            out,
            "\n#### {}\n\n```text\n{}\n```",
            escape_md(&row.sample.name),
            report.render_text().trim_end()
        );
        if !row.cite_keys.is_empty() {
            let _ = writeln!(out, "\nSources: [{}]", row.cite_keys.join(", "));
        }
    }
    Ok(out)
}
