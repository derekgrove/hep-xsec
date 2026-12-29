//! CSV and JSON readers for existing cross-section tables.

use serde::Deserialize;
use serde_json::Value;
use std::fmt;

use super::{TableFormat, TableRow};
use crate::error::{Result, XsecError};
use crate::import::JsonObject;
use crate::units::{split_unit_suffix, XsecUnit};

/// Row-level validation defect in an otherwise parseable table.
#[derive(Clone, Copy)]
pub(super) enum RowProblem {
    ColumnCount { found: usize, expected: usize },
    UnitConflict { inline: XsecUnit, column: XsecUnit },
}

type ParsedRow = (TableRow, Option<RowProblem>);

pub(super) fn parse_table(input: &str, format: TableFormat) -> Result<Vec<ParsedRow>> {
    let input = input.trim_start_matches('\u{feff}');
    let is_json = match format {
        TableFormat::Csv => false,
        TableFormat::Json => true,
        TableFormat::Auto => input.trim_start().starts_with(['[', '{']),
    };
    if is_json {
        parse_json(input)
    } else {
        parse_csv(input)
    }
}

/// How a column expresses an uncertainty.
#[derive(Clone, Copy)]
enum UncUnit {
    Rel,
    Percent,
    AbsPb,
}

fn is_name_column(column: &str) -> bool {
    matches!(
        column,
        "name"
            | "sample"
            | "sample_name"
            | "dataset"
            | "dataset_name"
            | "process"
            | "process_name"
            | "key"
            | "id"
    )
}

fn is_unit_column(column: &str) -> bool {
    matches!(column, "unit" | "units" | "xsec_unit")
}

/// The unit a cross-section column implies; columns that name none are in picobarns.
fn xsec_column(column: &str) -> Option<XsecUnit> {
    const QUANTITIES: [&str; 5] = ["xsec", "xs", "cross_section", "crosssection", "sigma"];
    if column == "value" {
        return Some(XsecUnit::Pb);
    }
    QUANTITIES
        .iter()
        .find_map(|quantity| match column.strip_prefix(quantity)? {
            "" => Some(XsecUnit::Pb),
            suffix => XsecUnit::from_symbol(suffix.strip_prefix('_')?),
        })
}

fn symmetric_unc_column(column: &str) -> Option<UncUnit> {
    match column {
        "unc" | "uncertainty" | "unc_rel" | "rel_unc" | "total_unc" | "err" | "error" => {
            Some(UncUnit::Rel)
        }
        "unc_pct" | "unc_percent" | "rel_unc_pct" => Some(UncUnit::Percent),
        "unc_pb" | "err_pb" | "total_uncertainty_pb" => Some(UncUnit::AbsPb),
        _ => None,
    }
}

fn down_unc_column(column: &str) -> Option<UncUnit> {
    match column {
        "unc_down" | "unc_dn" | "unc_down_rel" | "err_down" => Some(UncUnit::Rel),
        "unc_down_pct" | "unc_down_percent" => Some(UncUnit::Percent),
        "unc_down_pb" | "err_down_pb" => Some(UncUnit::AbsPb),
        _ => None,
    }
}

fn up_unc_column(column: &str) -> Option<UncUnit> {
    match column {
        "unc_up" | "unc_up_rel" | "err_up" => Some(UncUnit::Rel),
        "unc_up_pct" | "unc_up_percent" => Some(UncUnit::Percent),
        "unc_up_pb" | "err_up_pb" => Some(UncUnit::AbsPb),
        _ => None,
    }
}

/// One table value, from either format.
#[derive(Clone, Copy)]
enum Cell<'a> {
    Number(f64),
    Text(&'a str),
    Unusable,
}

impl<'a> Cell<'a> {
    fn from_json(value: &'a Value) -> Self {
        match value {
            Value::Number(n) => n.as_f64().map_or(Self::Unusable, Self::Number),
            Value::String(text) => Self::Text(text),
            _ => Self::Unusable,
        }
    }

    /// Read a cross section, whose unit comes from the unit column, else the text itself, else
    /// `default_unit`. Returns the unit with the value in picobarns.
    fn cross_section(
        self,
        default_unit: XsecUnit,
        unit_column: Option<&str>,
    ) -> (XsecUnit, Option<f64>, Option<RowProblem>) {
        let column = match unit_column.map(|symbol| XsecUnit::from_symbol(symbol.trim())) {
            Some(None) => return (default_unit, None, None),
            Some(unit) => unit,
            None => None,
        };
        let (number, inline) = match self {
            Self::Number(number) => (Some(number), None),
            Self::Text(text) => {
                let (number, unit) = split_unit_suffix(text);
                (number.parse().ok(), unit)
            }
            Self::Unusable => (None, None),
        };
        if let (Some(column), Some(inline)) = (column, inline) {
            if inline != column {
                let conflict = RowProblem::UnitConflict { inline, column };
                return (column, None, Some(conflict));
            }
        }
        let unit = column.or(inline).unwrap_or(default_unit);
        let xsec_pb = number
            .filter(|v| v.is_finite())
            .map(|v| v * unit.to_pb_factor());
        (unit, xsec_pb, None)
    }

    /// Read an uncertainty magnitude relative to the cross section.
    fn relative_unc(self, unit: UncUnit, xsec_pb: Option<f64>) -> Option<f64> {
        let (magnitude, unit) = match self {
            Self::Number(number) => (number, unit),
            Self::Text(text) => {
                let text = text
                    .trim()
                    .trim_start_matches("+-")
                    .trim_start_matches('±')
                    .trim();
                match text.strip_suffix('%') {
                    Some(percent) => (percent.trim().parse().ok()?, UncUnit::Percent),
                    None => (text.parse().ok()?, unit),
                }
            }
            Self::Unusable => return None,
        };
        if !magnitude.is_finite() {
            return None;
        }
        let magnitude = magnitude.abs();
        match unit {
            UncUnit::Rel => Some(magnitude),
            UncUnit::Percent => Some(magnitude * 0.01),
            UncUnit::AbsPb => {
                let xsec_pb = xsec_pb.filter(|v| v.is_finite() && *v > 0.0)?;
                Some(magnitude / xsec_pb)
            }
        }
    }
}

fn csv_error(reason: impl Into<String>) -> XsecError {
    XsecError::csv("<table>", reason)
}

fn parse_csv(input: &str) -> Result<Vec<ParsedRow>> {
    let mut lines = input
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .filter(|(_, line)| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        });
    let (_, header) = lines
        .next()
        .ok_or_else(|| csv_error("CSV table is empty"))?;
    let delimiter = [',', '\t']
        .into_iter()
        .find(|&delimiter| header.contains(delimiter))
        .ok_or_else(|| csv_error("could not detect comma or tab delimiter in header"))?;
    let headers: Vec<String> = split_delimited_line(header, delimiter)
        .iter()
        .map(|column| column.trim().to_ascii_lowercase())
        .collect();

    let name_at = headers
        .iter()
        .position(|column| is_name_column(column))
        .ok_or_else(|| {
            csv_error(format!(
                "missing sample name column (expected name/sample/dataset/process; found {headers:?})"
            ))
        })?;
    let (xsec_at, default_unit) = find_column(&headers, xsec_column).ok_or_else(|| {
        csv_error(format!(
            "missing cross-section column (expected xsec/xsec_pb/cross_section/xs/sigma; found {headers:?})"
        ))
    })?;
    let unit_at = headers.iter().position(|column| is_unit_column(column));
    let down = find_column(&headers, down_unc_column);
    let up = find_column(&headers, up_unc_column);
    let symmetric = find_column(&headers, symmetric_unc_column);

    let mut rows = Vec::new();
    for (line, text) in lines {
        let mut cells = split_delimited_line(text, delimiter);
        // Allow at most one trailing empty cell from a trailing delimiter (e.g. `foo,12.3,`).
        if cells.len() == headers.len() + 1 && cells.last().is_some_and(|c| c.trim().is_empty()) {
            cells.pop();
        }
        let has_all_columns = cells.len() == headers.len();
        let mut name = cells
            .get(name_at)
            .map_or(String::new(), |cell| cell.trim().to_string());
        if name.is_empty() {
            if has_all_columns {
                return Err(csv_error(format!("blank sample name at line {line}")));
            }
            name = format!("<line:{line}>");
        }

        if !has_all_columns {
            // The cells may be shifted, so keep the text from the cross section on, unparsed.
            let raw_value = match cells.get(xsec_at..) {
                Some(cells) if !cells.is_empty() => cells.join(&delimiter.to_string()),
                _ => text.to_string(),
            };
            let row = TableRow {
                name,
                xsec_pb: None,
                raw_value: raw_value.trim().to_string(),
                unit: default_unit,
                unc_down_rel: None,
                unc_up_rel: None,
                line,
            };
            let problem = RowProblem::ColumnCount {
                found: cells.len(),
                expected: headers.len(),
            };
            rows.push((row, Some(problem)));
            continue;
        }

        let raw_value = cells[xsec_at].trim();
        let unit_text = unit_at
            .map(|at| cells[at].trim())
            .filter(|unit| !unit.is_empty());
        let (unit, xsec_pb, problem) = Cell::Text(raw_value).cross_section(default_unit, unit_text);
        let relative_unc = |column: Option<(usize, UncUnit)>| {
            let (at, unit) = column?;
            Cell::Text(&cells[at]).relative_unc(unit, xsec_pb)
        };
        let mut unc_down_rel = relative_unc(down);
        let mut unc_up_rel = relative_unc(up);
        // Fall back to a symmetric uncertainty column only when neither one-sided value is set.
        if unc_down_rel.is_none() && unc_up_rel.is_none() {
            unc_down_rel = relative_unc(symmetric);
            unc_up_rel = unc_down_rel;
        }
        let row = TableRow {
            name,
            xsec_pb,
            raw_value: raw_value.to_string(),
            unit,
            unc_down_rel,
            unc_up_rel,
            line,
        };
        rows.push((row, problem));
    }
    Ok(rows)
}

/// First header that `classify` recognizes, with its position.
fn find_column<T>(headers: &[String], classify: impl Fn(&str) -> Option<T>) -> Option<(usize, T)> {
    let mut headers = headers.iter().enumerate();
    headers.find_map(|(at, column)| Some((at, classify(column)?)))
}

fn split_delimited_line(line: &str, delim: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' && current.trim().is_empty() {
            current.clear();
            in_quotes = true;
        } else if ch == delim {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

/// Custom top-level JSON structure preserving duplicate keys in object-map tables!
enum RawJsonTable {
    Array(Vec<serde_json::Value>),
    ObjectEntries(Vec<(String, serde_json::Value)>),
}

impl<'de> Deserialize<'de> for RawJsonTable {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct TableVisitor;
        impl<'de> serde::de::Visitor<'de> for TableVisitor {
            type Value = RawJsonTable;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON array of objects or a JSON object mapping sample names")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(v) = seq.next_element()? {
                    items.push(v);
                }
                Ok(RawJsonTable::Array(items))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some((k, v)) = map.next_entry()? {
                    entries.push((k, v));
                }
                Ok(RawJsonTable::ObjectEntries(entries))
            }
        }
        deserializer.deserialize_any(TableVisitor)
    }
}

fn json_error(reason: String) -> XsecError {
    XsecError::import("table", reason)
}

/// Read a list of row objects, a `{name: value or row}` map, or a wrapper object such as
/// `{"version": 1, "samples": [...]}` whose other keys are ignored.
fn parse_json(input: &str) -> Result<Vec<ParsedRow>> {
    let entries = match serde_json::from_str(input)? {
        RawJsonTable::Array(rows) => return parse_json_rows(&rows),
        RawJsonTable::ObjectEntries(entries) => entries,
    };
    let wrapped_rows = entries.iter().find_map(|(key, value)| {
        let is_wrapper = ["samples", "rows", "records", "data"]
            .iter()
            .any(|wrapper| key.eq_ignore_ascii_case(wrapper));
        value.as_array().filter(|_| is_wrapper)
    });
    if let Some(rows) = wrapped_rows {
        return parse_json_rows(rows);
    }

    let mut rows = Vec::with_capacity(entries.len());
    for (idx, (name, value)) in entries.into_iter().enumerate() {
        let line = idx + 1;
        if name.trim().is_empty() {
            return Err(json_error(format!(
                "JSON entry {line} has a blank sample name"
            )));
        }
        rows.push(match &value {
            Value::Object(fields) => parse_json_row(name, fields, line),
            scalar => {
                let (unit, xsec_pb, problem) =
                    Cell::from_json(scalar).cross_section(XsecUnit::Pb, None);
                let row = TableRow {
                    name,
                    xsec_pb,
                    raw_value: json_text(scalar),
                    unit,
                    unc_down_rel: None,
                    unc_up_rel: None,
                    line,
                };
                (row, problem)
            }
        });
    }
    Ok(rows)
}

fn parse_json_rows(items: &[Value]) -> Result<Vec<ParsedRow>> {
    items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let line = idx + 1;
            let fields = item
                .as_object()
                .ok_or_else(|| json_error(format!("JSON array item {line} is not an object")))?;
            let name = find_field(fields, |key, value| {
                value.as_str().filter(|_| is_name_column(key))
            });
            let name = name
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .ok_or_else(|| {
                    json_error(format!(
                        "JSON row {line} missing name/sample/dataset/process string field"
                    ))
                })?;
            Ok(parse_json_row(name.to_string(), fields, line))
        })
        .collect()
}

fn parse_json_row(name: String, fields: &JsonObject, line: usize) -> ParsedRow {
    let unit_text = find_field(fields, |key, value| {
        let unit = value.as_str().filter(|_| is_unit_column(key))?.trim();
        (!unit.is_empty()).then_some(unit)
    });
    let xsec = find_field(fields, |key, value| Some((value, xsec_column(key)?)));
    let (raw_value, (unit, xsec_pb, problem)) = match xsec {
        Some((value, default_unit)) => (
            json_text(value),
            Cell::from_json(value).cross_section(default_unit, unit_text),
        ),
        None => (String::new(), (XsecUnit::Pb, None, None)),
    };

    let relative_unc = |classify: fn(&str) -> Option<UncUnit>| {
        find_field(fields, |key, value| {
            Cell::from_json(value).relative_unc(classify(key)?, xsec_pb)
        })
    };
    let mut down = relative_unc(down_unc_column);
    let mut up = relative_unc(up_unc_column);
    if down.is_none() && up.is_none() {
        down = relative_unc(symmetric_unc_column);
        up = down;
    }
    let row = TableRow {
        name,
        xsec_pb,
        raw_value,
        unit,
        unc_down_rel: down,
        unc_up_rel: up,
        line,
    };
    (row, problem)
}

/// First result `pick` gives for a `(lowercase key, value)` pair of `fields`.
fn find_field<'a, T>(
    fields: &'a JsonObject,
    pick: impl Fn(&str, &'a Value) -> Option<T>,
) -> Option<T> {
    let mut fields = fields.iter();
    fields.find_map(|(key, value)| pick(&key.to_ascii_lowercase(), value))
}

fn json_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}
