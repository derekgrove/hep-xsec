use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::import::pack_writer::{toml_f64, toml_quote, ImportSource, PackWriter};
use crate::import::{parse_order_label, sanitize_slug, ImportMeta, JsonObject};
use crate::process::{validate_slug, AxisScale, MassMeV, Order};
use crate::provenance::SourceKind;
use crate::unc::{TotalRule, UncKind};
use crate::units::XsecUnit;

/// Maximum number of grid rows emitted inline in `pack.toml`; larger grids emit relative CSV tables.
const INLINE_POINT_LIMIT: usize = 16;

/// Importer name used in error messages and recorded provenance.
const IMPORTER: &str = "susy-wg";

/// Supported offline SUSY cross-section working group JSON formats.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SusyWgFormat {
    Auto,
    Fuenfundachtzig,
    Hepi,
}

impl SusyWgFormat {
    /// Canonical string identifier used in serialized files, reports, CLI output, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fuenfundachtzig => "fuenfundachtzig",
            Self::Hepi => "hepi",
        }
    }
}

/// Generated `xsec-pack/0` TOML plus any companion relative comment-free CSV tables.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct SusyPackOutput {
    pub pack_toml: String,
    pub tables: BTreeMap<String, String>,
    pub process_count: usize,
    /// Number of invalid individual grid points (`NaN`, `null`, `<= 0`) skipped during import.
    pub skipped_points: usize,
    /// Human-readable warnings describing skipped grid points or import caveats.
    pub warnings: Vec<String>,
}

/// Import an offline LHC SUSY-WG JSON file (`fuenfundachtzig/xsec` or `APN-Pucky/HEPi` format)
/// into a valid `xsec-pack/0` TOML document and companion relative CSV tables (for grids with
/// `> 16` points), using default in-memory provenance and `license = "LicenseRef-Unspecified"`.
pub fn import_susy_wg_json(
    input: &str,
    pack_id: &str,
    edition: &str,
    sqrt_s_tev: f64,
    format: SusyWgFormat,
) -> Result<SusyPackOutput> {
    let meta = ImportMeta::from_content("<in-memory>", input);
    import_susy_wg_json_with_meta(input, pack_id, edition, sqrt_s_tev, format, &meta)
}

/// Import an offline LHC SUSY-WG JSON file with explicit provenance and license metadata.
pub fn import_susy_wg_json_with_meta(
    input: &str,
    pack_id: &str,
    edition: &str,
    sqrt_s_tev: f64,
    format: SusyWgFormat,
    meta: &ImportMeta,
) -> Result<SusyPackOutput> {
    let source = ImportSource {
        importer: IMPORTER,
        key: "LHCSUSYWG",
        kind: SourceKind::Database,
        see_also: "https://twiki.cern.ch/twiki/bin/view/LHCPhysics/SUSYCrossSections",
    };
    let mut pack = PackWriter::new(pack_id, edition, sqrt_s_tev, source, meta)?;

    let root: Value = serde_json::from_str(&sanitize_bare_nonfinite_json(input))?;
    let entries = match &root {
        Value::Object(_) => std::slice::from_ref(&root),
        Value::Array(entries) if entries.is_empty() => {
            return Err(invalid("input JSON array is empty"))
        }
        Value::Array(entries) => entries,
        _ => {
            return Err(invalid(
                "expected top-level JSON object or array of objects",
            ))
        }
    };
    let entries: Vec<&JsonObject> = entries
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .ok_or_else(|| invalid("expected JSON objects in top-level array"))
        })
        .collect::<Result<_>>()?;

    let mut grids = Vec::new();
    let mut warnings = Vec::new();
    for (index, entry) in entries.into_iter().enumerate() {
        check_embedded_energy(entry, sqrt_s_tev)?;
        let format = match format {
            SusyWgFormat::Auto => detect_format(entry)?,
            explicit => explicit,
        };
        grids.extend(parse_entry(entry, index, format, &mut warnings)?);
    }

    let mut tables = BTreeMap::new();
    let mut seen_slugs = BTreeSet::new();
    for grid in &grids {
        validate_slug(&grid.slug)?;
        if !seen_slugs.insert(&grid.slug) {
            return Err(XsecError::AmbiguousMatch {
                target: grid.slug.clone(),
                candidates: vec![grid.slug.clone()],
            });
        }
        grid.write(&mut pack, sqrt_s_tev, &mut tables);
    }

    Ok(SusyPackOutput {
        pack_toml: pack.finish(),
        tables,
        process_count: grids.len(),
        skipped_points: warnings.len(),
        warnings,
    })
}

fn invalid(reason: impl Into<String>) -> XsecError {
    XsecError::import(IMPORTER, reason)
}

/// Convert bare Python-JSON non-finite literals (`NaN`, `Infinity`, `-Infinity`, etc.) outside
/// quoted string literals into quoted strings so `serde_json` parses real upstream
/// `fuenfundachtzig/xsec` files cleanly and individual invalid points can be skipped with warnings.
pub(crate) fn sanitize_bare_nonfinite_json(input: &str) -> Cow<'_, str> {
    if !input.contains("NaN") && !input.contains("Infinity") {
        return Cow::Borrowed(input);
    }
    const TOKENS: &[&str] = &["-Infinity", "+Infinity", "Infinity", "-NaN", "+NaN", "NaN"];
    let bytes = input.as_bytes();
    let is_word_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.');
    let bare_token_at = |at: usize| {
        let starts_word = at == 0 || !is_word_byte(bytes[at - 1]);
        TOKENS.iter().find(|token| {
            let end = at + token.len();
            starts_word
                && bytes[at..].starts_with(token.as_bytes())
                && !bytes.get(end).is_some_and(|&b| is_word_byte(b))
        })
    };

    let mut out = String::with_capacity(input.len() + 32);
    let mut copied = 0;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'"' {
            at = json_string_end(bytes, at);
        } else if let Some(token) = bare_token_at(at) {
            let _ = write!(out, "{}\"{token}\"", &input[copied..at]);
            at += token.len();
            copied = at;
        } else {
            at += 1;
        }
    }
    out.push_str(&input[copied..]);
    Cow::Owned(out)
}

/// Index just past the JSON string that opens at `start`, or the end of input if it never closes.
fn json_string_end(bytes: &[u8], start: usize) -> usize {
    let mut at = start + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => return at + 1,
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    bytes.len()
}

struct GridAxis {
    name: String,
    unit: String,
}

struct GridPoint {
    coords: Vec<MassMeV>,
    datum: Datum,
}

/// One cross section with its uncertainties as positive relative `(down, up)` magnitudes.
struct Datum {
    xsec: f64,
    unit: XsecUnit,
    uncs: Vec<(&'static str, (f64, f64))>,
}

impl Datum {
    fn components(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.uncs.iter().map(|(component, _)| *component)
    }
}

/// One pack process: points sorted by coordinate, all with the same unit and uncertainty components.
struct SusyGrid {
    slug: String,
    raw_ids: Vec<String>,
    order: Order,
    format: SusyWgFormat,
    axes: Vec<GridAxis>,
    points: Vec<GridPoint>,
}

fn data_object(entry: &JsonObject) -> Option<&JsonObject> {
    entry.get("data")?.as_object()
}

fn detect_format(entry: &JsonObject) -> Result<SusyWgFormat> {
    const FUENFUNDACHTZIG_KEYS: &[&str] = &[
        "xsec_pb",
        "unc_pb",
        "unc_up_pb",
        "unc_down_pb",
        "unc_scale_up_pb",
    ];
    const HEPI_KEYS: &[&str] = &[
        "xsec",
        "central",
        "mean",
        "unc_rel",
        "unc_up_rel",
        "unc_down_rel",
    ];

    let data =
        data_object(entry).ok_or_else(|| invalid("missing 'data' object in SUSY-WG JSON"))?;
    if data.is_empty() {
        return Err(invalid("'data' object is empty"));
    }
    if has_order_keyed_leaves(data) {
        return Ok(SusyWgFormat::Hepi);
    }

    let leaf = first_datum_leaf(data);
    let leaf_has_any =
        |keys: &[&str]| leaf.is_some_and(|leaf| keys.iter().any(|key| leaf.contains_key(*key)));
    let is_fuenfundachtzig = leaf_has_any(FUENFUNDACHTZIG_KEYS)
        || (!leaf_has_any(HEPI_KEYS) && entry.contains_key("process_id"));
    Ok(if is_fuenfundachtzig {
        SusyWgFormat::Fuenfundachtzig
    } else {
        SusyWgFormat::Hepi
    })
}

/// Whether a JSON key names a perturbative order, such as `"LO"` or `"NNLO+NNLL"`.
fn is_order_key(key: &str) -> bool {
    let key = key.trim().to_ascii_lowercase();
    let fixed_order = key.contains("nlo") || key.starts_with("lo+");
    let corrected = key.contains("nll") || key.contains("ew") || key.contains('+');
    matches!(key.as_str(), "lo" | "nlo" | "nnlo" | "n3lo") || (fixed_order && corrected)
}

fn has_order_keyed_leaves(map: &JsonObject) -> bool {
    map.iter().any(|(key, value)| {
        is_order_key(key)
            || value.as_object().is_some_and(|sub| {
                sub.keys().any(|key| is_order_key(key))
                    || (!is_datum_leaf(sub) && has_order_keyed_leaves(sub))
            })
    })
}

fn is_datum_leaf(map: &JsonObject) -> bool {
    const VALUE_KEYS: &[&str] = &["xsec_pb", "xsec_fb", "xsec", "value", "central", "mean"];
    VALUE_KEYS.iter().any(|key| map.contains_key(*key))
}

fn first_datum_leaf(map: &JsonObject) -> Option<&JsonObject> {
    map.values().filter_map(Value::as_object).find_map(|sub| {
        if is_datum_leaf(sub) {
            Some(sub)
        } else {
            first_datum_leaf(sub)
        }
    })
}

/// Extracts the sanitized process slug and raw upstream identifiers from an entry.
fn process_ids(entry: &JsonObject, index: usize) -> (String, Vec<String>) {
    let text = |value: &Value| {
        let trimmed = value.as_str()?.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    let fallback = format!("susy_proc_{index}");

    let process_id = entry.get("process_id");
    let raw_ids: Vec<String> = if let Some(Value::Array(ids)) = process_id {
        ids.iter().filter_map(text).collect()
    } else {
        let name = process_id.and_then(text).or_else(|| {
            let named = ["process", "name", "id"]
                .iter()
                .find_map(|key| entry.get(*key));
            named.and_then(text)
        });
        vec![name.unwrap_or_else(|| fallback.clone())]
    };
    let slug = raw_ids
        .first()
        .map_or(fallback, |id| sanitize_slug(id, "susy"));
    (slug, raw_ids)
}

fn check_embedded_energy(obj: &JsonObject, expected_sqrt_s_tev: f64) -> Result<()> {
    for (key, energy) in embedded_energies_tev(obj) {
        let Some(found_tev) = energy? else {
            continue;
        };
        let rel_diff =
            (found_tev - expected_sqrt_s_tev).abs() / expected_sqrt_s_tev.abs().max(1e-12);
        if rel_diff > 0.01 {
            return Err(invalid(format!(
                "embedded energy '{key}' ({found_tev} TeV) disagrees with caller sqrt_s_tev={expected_sqrt_s_tev} TeV by {:.2}%",
                rel_diff * 100.0
            )));
        }
        break;
    }
    Ok(())
}

/// Yields embedded energy fields in `obj` (most explicit keys first), parsed into TeV.
pub(crate) fn embedded_energies_tev(
    obj: &JsonObject,
) -> impl Iterator<Item = (&'static str, Result<Option<f64>>)> + '_ {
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
    const UNTAGGED_KEYS: &[&str] = &["energy", "Ecom", "ecom"];

    let groups = [
        (GEV_KEYS, Some(EnergyUnit::Gev)),
        (TEV_KEYS, Some(EnergyUnit::Tev)),
        (UNTAGGED_KEYS, None),
    ];
    groups.into_iter().flat_map(move |(keys, unit)| {
        keys.iter()
            .filter_map(move |&key| Some((key, parse_energy_tev(obj.get(key)?, unit))))
    })
}

#[derive(Clone, Copy)]
enum EnergyUnit {
    Gev,
    Tev,
}

/// Parse an energy in TeV; without a unit suffix or `key_unit`, values from 500 up are GeV.
fn parse_energy_tev(val: &Value, key_unit: Option<EnergyUnit>) -> Result<Option<f64>> {
    let (energy, unit, shown) = match val {
        Value::Null => return Ok(None),
        Value::Number(n) => {
            let v = n
                .as_f64()
                .ok_or_else(|| invalid(format!("non-representable energy value '{n}'")))?;
            (v, key_unit, format!("value '{v}'"))
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let lower = trimmed.to_ascii_lowercase();
            let (number, unit) = if let Some(number) = lower.strip_suffix("tev") {
                (number, Some(EnergyUnit::Tev))
            } else if let Some(number) = lower.strip_suffix("gev") {
                (number, Some(EnergyUnit::Gev))
            } else {
                (lower.as_str(), key_unit)
            };
            let v = number
                .trim()
                .parse()
                .map_err(|_| invalid(format!("cannot parse embedded energy '{trimmed}'")))?;
            (v, unit, format!("'{trimmed}'"))
        }
        other => {
            return Err(invalid(format!(
                "unexpected JSON type for embedded energy: {other}"
            )))
        }
    };
    if !energy.is_finite() || energy <= 0.0 {
        return Err(invalid(format!("invalid embedded energy {shown}")));
    }
    let is_gev = match unit {
        Some(unit) => matches!(unit, EnergyUnit::Gev),
        None => energy >= 500.0,
    };
    Ok(Some(if is_gev { energy / 1000.0 } else { energy }))
}

/// Axes declared by the entry's `parameters`, which real files write in several shapes:
/// - `[["m_slep"]]` -> 1D axis `m_slep`
/// - `[["m_gl"], ["m_sq"]]` -> 2D axes `m_gl`, `m_sq`
/// - `[["m_gl", "m_sq"]]` on 2D data -> flatten to `m_gl`, `m_sq`
/// - `[["m_c1", "m_n2"]]` on 1D degenerate-mass data -> 1D axis `m_c1`
///
/// Falls back to `m1`, `m2`, ... when the declaration is absent or does not fit the data.
fn grid_axes(entry: &JsonObject, ndim: usize) -> Vec<GridAxis> {
    let declared = match entry.get("parameters") {
        Some(Value::Array(items)) => items.as_slice(),
        _ => &[],
    };
    let declared = match declared {
        [Value::Array(inner)] if ndim > 1 && inner.len() == ndim => inner.as_slice(),
        _ => declared,
    };
    let axes: Vec<GridAxis> = declared
        .iter()
        .enumerate()
        .filter_map(|(index, item)| declared_axis(item, index))
        .collect();
    if axes.len() == ndim {
        return axes;
    }
    (0..ndim)
        .map(|index| GridAxis {
            name: default_axis_name(index),
            unit: "GeV".to_string(),
        })
        .collect()
}

fn default_axis_name(index: usize) -> String {
    format!("m{}", index + 1)
}

fn declared_axis(item: &Value, index: usize) -> Option<GridAxis> {
    let (name, unit) = match item {
        Value::String(name) if !name.trim().is_empty() => (name.as_str(), None),
        Value::Object(axis) => {
            let name = axis.get("name").or_else(|| axis.get("id"));
            let unit = axis.get("unit").and_then(Value::as_str).map(str::trim);
            (name.and_then(Value::as_str).unwrap_or(""), unit)
        }
        Value::Array(inner) => return inner.iter().find_map(|sub| declared_axis(sub, index)),
        _ => return None,
    };
    Some(GridAxis {
        name: sanitize_slug(name.trim(), &default_axis_name(index)),
        unit: unit
            .filter(|unit| !unit.is_empty())
            .unwrap_or("GeV")
            .to_string(),
    })
}

fn parse_mass_key_list(raw_key: &str) -> Result<Vec<MassMeV>> {
    let trimmed = raw_key
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if trimmed.contains(',') {
        trimmed
            .split(',')
            .map(|part| MassMeV::parse_gev_str(part.trim()))
            .collect()
    } else {
        Ok(vec![MassMeV::parse_gev_str(trimmed)?])
    }
}

/// Reason a grid point could not be parsed: skippable upstream placeholder vs. fatal format error.
enum PointError {
    /// The upstream file marks the point as invalid; skip it with this reason.
    Skip(String),
    /// The file is malformed; stop the import.
    Fail(XsecError),
}

type PointResult<T> = std::result::Result<T, PointError>;

fn malformed<T>(reason: String) -> PointResult<T> {
    Err(PointError::Fail(invalid(reason)))
}

fn point_number(value: &Value, field: &str) -> PointResult<f64> {
    let (number, shown) = match value {
        Value::Null => (None, "null".to_string()),
        Value::Number(n) => (n.as_f64(), n.to_string()),
        Value::String(text) => {
            let trimmed = text.trim();
            let shown = format!("'{trimmed}'");
            let is_missing = ["", "null", "none", "n/a", "na", "-"]
                .iter()
                .any(|word| trimmed.eq_ignore_ascii_case(word));
            match trimmed.parse() {
                _ if is_missing => (None, shown),
                Ok(number) => (Some(number), shown),
                Err(_) => return malformed(format!("cannot parse '{text}' as float in '{field}'")),
            }
        }
        other => {
            return malformed(format!("expected numeric value for '{field}', got {other}"));
        }
    };
    number
        .filter(|v| v.is_finite())
        .ok_or_else(|| PointError::Skip(format!("{field}={shown}")))
}

fn positive_xsec(value: &Value, field: &str) -> PointResult<f64> {
    let xsec = point_number(value, field)?;
    if xsec <= 0.0 {
        return Err(PointError::Skip(format!(
            "non-positive cross section {field}={xsec}"
        )));
    }
    Ok(xsec)
}

fn declared_xsec_unit(entry: &JsonObject) -> Result<XsecUnit> {
    match entry.get("unit").or_else(|| entry.get("xsec_unit")) {
        None | Some(Value::Null) => Ok(XsecUnit::Pb),
        Some(Value::String(symbol)) => XsecUnit::from_symbol(symbol.trim()).ok_or_else(|| {
            invalid(format!(
                "unrecognized cross-section unit '{}' (expected pb, fb, nb, or mb)",
                symbol.trim().to_ascii_lowercase()
            ))
        }),
        Some(other) => Err(invalid(format!(
            "expected cross-section unit string (pb, fb, nb, or mb), got {other}"
        ))),
    }
}

/// How an uncertainty field expresses its magnitude.
#[derive(Debug, Clone, Copy)]
enum UncUnit {
    Rel,
    Percent,
    /// Absolute uncertainty in the same unit as the entry's cross section.
    SameAsXsec,
    Abs(XsecUnit),
    /// Uses the entry's declared uncertainty unit, defaulting to absolute when unspecified.
    Declared,
}

/// Default uncertainty unit for fields without an explicit unit suffix.
fn declared_unc_unit(entry: &JsonObject) -> UncUnit {
    let hint = ["unc_kind", "uncertainty_type", "unc_type"]
        .iter()
        .find_map(|key| entry.get(*key))
        .and_then(Value::as_str)
        .map(|hint| hint.trim().to_ascii_lowercase());
    match hint.as_deref() {
        Some("rel" | "relative") => UncUnit::Rel,
        Some("rel_percent" | "percent" | "%") => UncUnit::Percent,
        _ => UncUnit::SameAsXsec,
    }
}

/// Field names that may hold one uncertainty component, in order of precedence.
struct UncFields {
    /// `(down, up)` field pairs, tried before any symmetric field.
    asymmetric: &'static [(&'static str, &'static str, UncUnit)],
    symmetric: &'static [(&'static str, UncUnit)],
}

const PB: UncUnit = UncUnit::Abs(XsecUnit::Pb);
const FB: UncUnit = UncUnit::Abs(XsecUnit::Fb);
const NB: UncUnit = UncUnit::Abs(XsecUnit::Nb);
const MB: UncUnit = UncUnit::Abs(XsecUnit::Mb);
const REL: UncUnit = UncUnit::Rel;
const PERCENT: UncUnit = UncUnit::Percent;
const DECLARED: UncUnit = UncUnit::Declared;

const SCALE_FIELDS: UncFields = UncFields {
    asymmetric: &[
        ("unc_scale_down_pb", "unc_scale_up_pb", PB),
        ("unc_scale_down_fb", "unc_scale_up_fb", FB),
        ("unc_scale_down_nb", "unc_scale_up_nb", NB),
        ("unc_scale_down_mb", "unc_scale_up_mb", MB),
        ("unc_scale_down_rel", "unc_scale_up_rel", REL),
        ("unc_scale_down_pct", "unc_scale_up_pct", PERCENT),
        ("unc_scale_down_percent", "unc_scale_up_percent", PERCENT),
        ("scale_down_rel", "scale_up_rel", REL),
        ("scale_down_pb", "scale_up_pb", PB),
        ("scale_down_fb", "scale_up_fb", FB),
        ("unc_scale_down", "unc_scale_up", DECLARED),
        ("scale_down", "scale_up", DECLARED),
    ],
    symmetric: &[
        ("unc_scale_pb", PB),
        ("unc_scale_fb", FB),
        ("unc_scale_rel", REL),
        ("unc_scale_pct", PERCENT),
        ("unc_scale_percent", PERCENT),
        ("unc_scale", DECLARED),
        ("scale", DECLARED),
    ],
};

const PDF_ALPHAS_FIELDS: UncFields = UncFields {
    asymmetric: &[
        ("unc_pdfas_down_pb", "unc_pdfas_up_pb", PB),
        ("unc_pdfas_down_fb", "unc_pdfas_up_fb", FB),
        ("unc_pdf_alphas_down_pb", "unc_pdf_alphas_up_pb", PB),
        ("unc_pdf_alphas_down_fb", "unc_pdf_alphas_up_fb", FB),
        ("unc_pdfas_down_rel", "unc_pdfas_up_rel", REL),
        ("unc_pdf_alphas_down_rel", "unc_pdf_alphas_up_rel", REL),
        ("unc_pdfas_down_pct", "unc_pdfas_up_pct", PERCENT),
        ("unc_pdfas_down_percent", "unc_pdfas_up_percent", PERCENT),
        ("pdf_alphas_down", "pdf_alphas_up", DECLARED),
    ],
    symmetric: &[
        ("unc_pdfas_pb", PB),
        ("unc_pdfas_fb", FB),
        ("unc_pdf_alphas_pb", PB),
        ("unc_pdf_alphas_fb", FB),
        ("unc_pdfas_rel", REL),
        ("unc_pdf_alphas_rel", REL),
        ("unc_pdfas_pct", PERCENT),
        ("unc_pdfas_percent", PERCENT),
        ("unc_pdfas", DECLARED),
    ],
};

const PDF_FIELDS: UncFields = UncFields {
    asymmetric: &[
        ("unc_pdf_down_pb", "unc_pdf_up_pb", PB),
        ("unc_pdf_down_fb", "unc_pdf_up_fb", FB),
        ("unc_pdf_down_nb", "unc_pdf_up_nb", NB),
        ("unc_pdf_down_mb", "unc_pdf_up_mb", MB),
        ("unc_pdf_down_rel", "unc_pdf_up_rel", REL),
        ("unc_pdf_down_pct", "unc_pdf_up_pct", PERCENT),
        ("unc_pdf_down_percent", "unc_pdf_up_percent", PERCENT),
        ("pdf_down_rel", "pdf_up_rel", REL),
        ("pdf_down_pb", "pdf_up_pb", PB),
        ("pdf_down_fb", "pdf_up_fb", FB),
        ("unc_pdf_down", "unc_pdf_up", DECLARED),
        ("pdf_down", "pdf_up", DECLARED),
    ],
    symmetric: &[
        ("unc_pdf_pb", PB),
        ("unc_pdf_fb", FB),
        ("unc_pdf_rel", REL),
        ("unc_pdf_pct", PERCENT),
        ("unc_pdf_percent", PERCENT),
        ("unc_pdf", DECLARED),
        ("pdf", DECLARED),
    ],
};

const TOTAL_FIELDS: UncFields = UncFields {
    asymmetric: &[
        ("unc_down_pb", "unc_up_pb", PB),
        ("unc_down_fb", "unc_up_fb", FB),
        ("unc_down_nb", "unc_up_nb", NB),
        ("unc_down_mb", "unc_up_mb", MB),
        ("unc_down_rel", "unc_up_rel", REL),
        ("rel_unc_down", "rel_unc_up", REL),
        ("unc_down_pct", "unc_up_pct", PERCENT),
        ("unc_down_percent", "unc_up_percent", PERCENT),
        ("unc_down", "unc_up", DECLARED),
        ("down", "up", DECLARED),
        ("err_down", "err_up", DECLARED),
    ],
    symmetric: &[
        ("unc_pb", PB),
        ("unc_fb", FB),
        ("unc_nb", NB),
        ("unc_mb", MB),
        ("unc_abs", UncUnit::SameAsXsec),
        ("unc_rel", REL),
        ("rel_unc", REL),
        ("unc_pct", PERCENT),
        ("unc_percent", PERCENT),
        ("unc", DECLARED),
        ("err", DECLARED),
        ("std", DECLARED),
    ],
};

/// Reads the grid points of one entry, collecting a warning for each point it has to skip.
struct GridReader<'a> {
    slug: &'a str,
    /// Default unit for cross-section fields without an explicit unit suffix.
    xsec_unit: XsecUnit,
    /// Resolves [`UncUnit::Declared`].
    unc_unit: UncUnit,
    warnings: &'a mut Vec<String>,
}

impl GridReader<'_> {
    /// Collect `{mass: {mass: datum}}` nests of any depth.
    fn read_nested(
        &mut self,
        map: &JsonObject,
        prefix: &[MassMeV],
        points: &mut Vec<GridPoint>,
    ) -> Result<()> {
        for (key, value) in map {
            let coords = extend_coords(prefix, key)?;
            match value {
                Value::Object(sub) if !is_datum_leaf(sub) => {
                    self.read_nested(sub, &coords, points)?;
                }
                leaf => points.extend(self.read_point(leaf, &coords, None)?),
            }
        }
        Ok(())
    }

    /// Collect `{mass: {order: datum}}` nests of any depth, one point list per order label.
    fn read_by_order(
        &mut self,
        map: &JsonObject,
        prefix: &[MassMeV],
        by_order: &mut BTreeMap<String, Vec<GridPoint>>,
    ) -> Result<()> {
        if !map.is_empty() && map.keys().all(|key| is_order_key(key)) {
            if prefix.is_empty() {
                return Err(invalid(
                    "found order-keyed entry without enclosing mass coordinate",
                ));
            }
            for (order, leaf) in map {
                if let Some(point) = self.read_point(leaf, prefix, Some(order))? {
                    by_order.entry(order.clone()).or_default().push(point);
                }
            }
            return Ok(());
        }

        for (key, value) in map {
            let coords = extend_coords(prefix, key)?;
            match value {
                Value::Null => self.warnings.push(format!(
                    "process '{}': skipped null entry at ({})",
                    self.slug,
                    coords_label(&coords)
                )),
                Value::Object(sub) => self.read_by_order(sub, &coords, by_order)?,
                _ => {
                    return Err(invalid(format!(
                        "expected nested object under mass key '{key}' in HEPi JSON"
                    )))
                }
            }
        }
        Ok(())
    }

    /// Read one point, or note why it was skipped.
    fn read_point(
        &mut self,
        value: &Value,
        coords: &[MassMeV],
        order: Option<&str>,
    ) -> Result<Option<GridPoint>> {
        match self.datum(value) {
            Ok(datum) => Ok(Some(GridPoint {
                coords: coords.to_vec(),
                datum,
            })),
            Err(PointError::Fail(error)) => Err(error),
            Err(PointError::Skip(reason)) => {
                let order = order.map_or(String::new(), |order| format!(" ({order})"));
                self.warnings.push(format!(
                    "process '{}'{order}: skipped invalid grid point ({}): {reason}",
                    self.slug,
                    coords_label(coords)
                ));
                Ok(None)
            }
        }
    }

    /// Read a bare number, `[xsec, unc]`, `[xsec, down, up]`, or an object with named fields.
    fn datum(&self, value: &Value) -> PointResult<Datum> {
        let items = match value {
            Value::Null => return Err(PointError::Skip("null grid point".to_string())),
            Value::Object(fields) => return self.datum_from_fields(fields),
            Value::Number(_) | Value::String(_) => std::slice::from_ref(value),
            Value::Array(items) if (1..=3).contains(&items.len()) => items,
            Value::Array(items) => {
                return malformed(format!(
                    "expected [xsec], [xsec, unc], or [xsec, down, up], got len {}",
                    items.len()
                ))
            }
            other => return malformed(format!("unexpected datum JSON type: {other}")),
        };
        let xsec = positive_xsec(&items[0], "xsec")?;
        let magnitude = |value: &Value, field: &str| {
            let magnitude = point_number(value, field)?.abs();
            Ok(self.relative(magnitude, UncUnit::Declared, xsec, self.xsec_unit))
        };
        let total = match items {
            [_, unc] => {
                let unc = magnitude(unc, "unc")?;
                Some((unc, unc))
            }
            [_, down, up] => Some((magnitude(down, "unc_down")?, magnitude(up, "unc_up")?)),
            _ => None,
        };
        Ok(Datum {
            xsec,
            unit: self.xsec_unit,
            uncs: total.map(|total| ("total", total)).into_iter().collect(),
        })
    }

    fn datum_from_fields(&self, fields: &JsonObject) -> PointResult<Datum> {
        let candidates = [
            ("xsec_pb", "xsec_pb", XsecUnit::Pb),
            ("xsec_fb", "xsec_fb", XsecUnit::Fb),
            ("xsec", "xsec", self.xsec_unit),
            ("value", "xsec", self.xsec_unit),
            ("central", "xsec", self.xsec_unit),
            ("mean", "xsec", self.xsec_unit),
        ];
        let Some((value, shown_field, unit)) = candidates
            .into_iter()
            .find_map(|(key, shown, unit)| Some((fields.get(key)?, shown, unit)))
        else {
            return malformed("datum object missing xsec_pb / xsec_fb / xsec / value".to_string());
        };
        let xsec = positive_xsec(value, shown_field)?;
        let component = |names: &UncFields| self.component(fields, names, xsec, unit);

        // A split scale + PDF uncertainty wins over a quoted total, which wins over scale alone.
        let mut uncs = Vec::new();
        if let Some(scale) = component(&SCALE_FIELDS)? {
            uncs.push(("scale", scale));
            for (name, names) in [("pdf_alphas", &PDF_ALPHAS_FIELDS), ("pdf", &PDF_FIELDS)] {
                if let Some(pdf) = component(names)? {
                    uncs.push((name, pdf));
                    return Ok(Datum { xsec, unit, uncs });
                }
            }
        }
        if let Some(total) = component(&TOTAL_FIELDS)? {
            uncs = vec![("total", total)];
        }
        Ok(Datum { xsec, unit, uncs })
    }

    /// Read the first of `names` present in `fields` as a relative `(down, up)` pair.
    fn component(
        &self,
        fields: &JsonObject,
        names: &UncFields,
        xsec: f64,
        xsec_unit: XsecUnit,
    ) -> PointResult<Option<(f64, f64)>> {
        for &(down_key, up_key, unit) in names.asymmetric {
            if let (Some(down), Some(up)) = (fields.get(down_key), fields.get(up_key)) {
                let down = point_number(down, down_key)?.abs();
                let up = point_number(up, up_key)?.abs();
                return Ok(Some((
                    self.relative(down, unit, xsec, xsec_unit),
                    self.relative(up, unit, xsec, xsec_unit),
                )));
            }
        }
        for &(key, unit) in names.symmetric {
            if let Some(value) = fields.get(key) {
                let magnitude = point_number(value, key)?.abs();
                let unc = self.relative(magnitude, unit, xsec, xsec_unit);
                return Ok(Some((unc, unc)));
            }
        }
        Ok(None)
    }

    fn relative(&self, magnitude: f64, unit: UncUnit, xsec: f64, xsec_unit: XsecUnit) -> f64 {
        match unit {
            UncUnit::Rel => magnitude,
            UncUnit::Percent => magnitude * 0.01,
            UncUnit::SameAsXsec => magnitude / xsec,
            UncUnit::Abs(unit) => {
                (magnitude * unit.to_pb_factor()) / (xsec * xsec_unit.to_pb_factor())
            }
            UncUnit::Declared => self.relative(magnitude, self.unc_unit, xsec, xsec_unit),
        }
    }
}

fn extend_coords(prefix: &[MassMeV], key: &str) -> Result<Vec<MassMeV>> {
    let mut coords = prefix.to_vec();
    coords.extend(parse_mass_key_list(key)?);
    Ok(coords)
}

fn coords_label(coords: &[MassMeV]) -> String {
    let labels: Vec<String> = coords.iter().map(|m| format!("{} GeV", m.gev())).collect();
    labels.join(", ")
}

/// Read one top-level entry: a single grid, or one grid per order for HEPi's order-keyed files.
fn parse_entry(
    entry: &JsonObject,
    index: usize,
    format: SusyWgFormat,
    warnings: &mut Vec<String>,
) -> Result<Vec<SusyGrid>> {
    let is_hepi = format == SusyWgFormat::Hepi;
    let (slug, raw_ids) = process_ids(entry, index);
    let already_skipped = warnings.len();
    let mut reader = GridReader {
        slug: &slug,
        xsec_unit: declared_xsec_unit(entry)?,
        unc_unit: declared_unc_unit(entry),
        warnings,
    };
    let data = data_object(entry).ok_or_else(|| {
        let layout = if is_hepi {
            "HEPi"
        } else {
            "fuenfundachtzig/xsec"
        };
        invalid(format!("missing 'data' object in {layout} JSON"))
    })?;

    if is_hepi && has_order_keyed_leaves(data) {
        let mut by_order = BTreeMap::new();
        reader.read_by_order(data, &[], &mut by_order)?;
        if by_order.is_empty() {
            let skipped = reader.warnings.len() - already_skipped;
            return Err(invalid(format!(
                "no valid positive order-keyed cross-section points found in HEPi JSON for '{slug}' (skipped {skipped} invalid point(s))"
            )));
        }
        let several = by_order.len() > 1;
        return by_order
            .into_iter()
            .map(|(order, points)| {
                let slug = if several {
                    format!("{slug}_{}", sanitize_slug(&order, "ord"))
                } else {
                    slug.clone()
                };
                SusyGrid::new(slug, raw_ids.clone(), &order, format, entry, points)
            })
            .collect();
    }

    let mut points = Vec::new();
    reader.read_nested(data, &[], &mut points)?;
    if points.is_empty() {
        let skipped = reader.warnings.len() - already_skipped;
        let data = if is_hepi { "HEPi 'data'" } else { "'data'" };
        return Err(invalid(format!(
            "no valid positive grid points remained in {data} for '{slug}' (skipped {skipped} invalid point(s))"
        )));
    }
    let order = entry.get("order").and_then(Value::as_str);
    let grid = SusyGrid::new(
        slug,
        raw_ids,
        order.unwrap_or("NLO+NLL"),
        format,
        entry,
        points,
    )?;
    Ok(vec![grid])
}

impl SusyGrid {
    /// Sort the (non-empty) points and check that they form one consistent grid.
    fn new(
        slug: String,
        raw_ids: Vec<String>,
        order: &str,
        format: SusyWgFormat,
        entry: &JsonObject,
        mut points: Vec<GridPoint>,
    ) -> Result<Self> {
        let ndim = points[0].coords.len();
        if !(1..=6).contains(&ndim) {
            return Err(invalid(format!(
                "unsupported grid dimensionality {ndim} (expected 1..=6)"
            )));
        }
        if let Some(odd) = points.iter().find(|point| point.coords.len() != ndim) {
            return Err(invalid(format!(
                "inconsistent coordinate dimensionality in grid: expected {ndim}, got {}",
                odd.coords.len()
            )));
        }

        points.sort_by(|a, b| a.coords.cmp(&b.coords));
        if let Some(pair) = points.windows(2).find(|p| p[0].coords == p[1].coords) {
            return Err(invalid(format!(
                "duplicate grid coordinate {:?}",
                pair[0].coords
            )));
        }

        let first = &points[0].datum;
        for GridPoint { datum, .. } in &points {
            if datum.unit != first.unit {
                return Err(invalid(format!(
                    "mixed cross-section units within one grid ({} vs {})",
                    first.unit, datum.unit
                )));
            }
            if !datum.components().eq(first.components()) {
                return Err(invalid(
                    "inconsistent uncertainty schema across points in one grid",
                ));
            }
        }

        Ok(Self {
            slug,
            raw_ids,
            order: parse_order_label(order),
            format,
            axes: grid_axes(entry, ndim),
            points,
        })
    }

    /// Append this grid as a `[[process]]`, adding a companion CSV when it has many points.
    fn write(&self, pack: &mut PackWriter, sqrt_s_tev: f64, tables: &mut BTreeMap<String, String>) {
        let first = &self.points[0].datum;
        let axis_values: Vec<BTreeSet<MassMeV>> = (0..self.axes.len())
            .map(|axis| self.points.iter().map(|p| p.coords[axis]).collect())
            .collect();

        pack.process(&self.slug, sqrt_s_tev, &self.order, &[], first.unit);
        let axes: Vec<String> = self
            .axes
            .iter()
            .zip(&axis_values)
            .map(|(axis, values)| {
                let all_positive = values.iter().all(|m| m.mev() > 0);
                let scale = if all_positive {
                    AxisScale::Log
                } else {
                    AxisScale::Linear
                };
                format!(
                    "{{ name = {}, unit = {}, scale = \"{}\" }}",
                    toml_quote(&axis.name),
                    toml_quote(&axis.unit),
                    scale.as_str()
                )
            })
            .collect();
        pack.raw("axes", format_args!("[{}]", axes.join(", ")));
        pack.string("interp", interpolation(&axis_values, self.points.len()));

        let has_unc = !first.uncs.is_empty();
        if has_unc {
            let total_rule = if first.components().eq(["total"]) {
                TotalRule::Given
            } else {
                TotalRule::Quadrature
            };
            pack.raw(
                "unc",
                format_args!(
                    "{{ kind = \"{}\", total_rule = \"{}\" }}",
                    UncKind::Rel.as_str(),
                    total_rule.as_str()
                ),
            );
        }
        pack.string("x-susy-format", self.format.as_str());
        if !self.raw_ids.is_empty() {
            pack.strings("x-process-ids", &self.raw_ids);
        }

        let mut columns: Vec<String> = self.axes.iter().map(|axis| axis.name.clone()).collect();
        columns.push("xsec".to_string());
        for component in first.components() {
            columns.push(format!("{component}_down"));
            columns.push(format!("{component}_up"));
        }
        if self.points.len() > INLINE_POINT_LIMIT {
            let path = format!("tables/{}.csv", self.slug);
            pack.string("table", &path);
            let mut csv = columns.join(",") + "\n";
            for point in &self.points {
                let _ = writeln!(csv, "{}", point.cells().join(","));
            }
            tables.insert(path, csv);
        } else {
            pack.strings("columns", &columns);
            let mut rows = String::new();
            for point in &self.points {
                let _ = writeln!(rows, "  [{}],", point.cells().join(", "));
            }
            pack.raw("points", format_args!("[\n{rows}]"));
        }

        let primary_id = self.raw_ids.first().unwrap_or(&self.slug);
        let location = format!("format={}, process={primary_id}", self.format.as_str());
        let transform =
            has_unc.then_some("uncertainties normalized to positive relative fractions");
        pack.origin(&location, transform);
    }
}

impl GridPoint {
    fn cells(&self) -> Vec<String> {
        let coords = self.coords.iter().map(|m| m.gev());
        let uncs = self
            .datum
            .uncs
            .iter()
            .flat_map(|&(_, (down, up))| [down, up]);
        coords
            .chain([self.datum.xsec])
            .chain(uncs)
            .map(toml_f64)
            .collect()
    }
}

/// Interpolate one-dimensional grids and complete tensor grids; scattered points only match exactly.
fn interpolation(axis_values: &[BTreeSet<MassMeV>], points: usize) -> &'static str {
    if axis_values.len() == 1 {
        return if points >= 4 { "pchip" } else { "linear" };
    }
    let tensor_size = axis_values
        .iter()
        .try_fold(1usize, |size, values| size.checked_mul(values.len()));
    let complete = tensor_size == Some(points) && axis_values.iter().all(|v| v.len() >= 2);
    if complete {
        "linear"
    } else {
        "none"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::PackRegistry;
    use crate::pack::Pack;
    use crate::process::{InterpMethod, ProcessGrid, SqrtSGeV};
    use crate::provenance::{EntryOrigin, SourceKind};

    const FUENF_1D_SPLIT: &str = include_str!("../../tests/fixtures/susy_wg_fuenf_1d_split.json");
    const FUENF_2D_NOPARAMS: &str =
        include_str!("../../tests/fixtures/susy_wg_fuenf_2d_noparams.json");
    const HEPI_MULTI: &str = include_str!("../../tests/fixtures/susy_wg_hepi.json");

    #[test]
    fn fuenfundachtzig_1d_split_unc_emits_csv_table_and_roundtrips_pchip() {
        let out = import_susy_wg_json(
            FUENF_1D_SPLIT,
            "susy-synth-1d",
            "2026.01",
            13.0,
            SusyWgFormat::Auto,
        )
        .expect("fuenfundachtzig 1D imports cleanly");

        assert_eq!(out.process_count, 1);
        // 18 points > 16 => emits relative comment-free CSV table!
        assert_eq!(out.tables.len(), 1);
        let csv = out
            .tables
            .get("tables/synth_hino_n2c1.csv")
            .expect("companion CSV emitted");
        assert!(!csv.lines().any(|l| l.trim_start().starts_with('#')));
        assert!(csv.starts_with("m_hino,xsec,scale_down,scale_up,pdf_down,pdf_up\n"));

        let pack = Pack::from_toml_str(&out.pack_toml, |k| out.tables.get(k).map(String::as_str))
            .expect("round-trips through Pack::from_toml_str");
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert!(!out.pack_toml.contains("CC-BY-4.0"));
        assert_eq!(pack.sources["LHCSUSYWG"].kind, Some(SourceKind::Database));
        assert_eq!(out.skipped_points, 0);
        assert!(out.warnings.is_empty());
        assert_eq!(pack.processes.len(), 1);
        let proc = &pack.processes[0];
        assert!(matches!(
            proc.origin,
            Some(EntryOrigin::Imported { ref importer, .. }) if importer == "susy-wg"
        ));
        assert!(matches!(
            proc.grid,
            ProcessGrid::Grid1D(ref g) if g.interp == InterpMethod::Pchip
        ));

        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();
        let e = SqrtSGeV::from_tev(13.0).unwrap();

        // Exact node from '110p0' key returns exact tabulated value & normalized positive uncertainties!
        let exact = reg
            .lookup(
                "susy-synth-1d:synth_hino_n2c1",
                e,
                &BTreeMap::from([("m_hino".to_string(), 110.0)]),
            )
            .unwrap();
        assert!(exact.eval.exact_node);
        assert_eq!(exact.eval.xsec.pb().to_bits(), 8.95_f64.to_bits());
        assert!((exact.eval.unc.components["scale"].down - (0.32 / 8.95)).abs() < 1e-12);
        assert!((exact.eval.unc.components["scale"].up - (0.30 / 8.95)).abs() < 1e-12);
        assert!((exact.eval.unc.components["pdf"].down - (0.23 / 8.95)).abs() < 1e-12);

        // Off-node 1D PCHIP interpolation succeeds between 110 and 120 GeV.
        let interp = reg
            .lookup(
                "susy-synth-1d:synth_hino_n2c1",
                e,
                &BTreeMap::from([("m_hino".to_string(), 115.0)]),
            )
            .unwrap();
        assert!(!interp.eval.exact_node);
        assert!(interp.eval.xsec.pb() > 6.62 && interp.eval.xsec.pb() < 8.95);
    }

    #[test]
    fn fuenfundachtzig_2d_missing_parameters_triangular_uses_interp_none() {
        let out = import_susy_wg_json(
            FUENF_2D_NOPARAMS,
            "susy-synth-2d",
            "2026.01",
            13.0,
            SusyWgFormat::Fuenfundachtzig,
        )
        .expect("fuenfundachtzig 2D without parameters imports cleanly");

        assert_eq!(out.process_count, 1);
        assert!(out.tables.is_empty()); // 6 points <= 16 -> inline
        assert!(out.pack_toml.contains("interp = \"none\""));

        let pack = Pack::from_toml_str(&out.pack_toml, |k| out.tables.get(k).map(String::as_str))
            .expect("2D triangular pack parses cleanly");
        assert!(matches!(pack.processes[0].grid, ProcessGrid::DiscreteND(_)));

        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();
        let e = SqrtSGeV::from_tev(13.0).unwrap();

        // Exact node hit succeeds and normalizes negative unc_down_pb (-0.031 -> +0.031 / 0.215).
        let exact = reg
            .lookup(
                "susy-synth-2d:synth_glsq_tri",
                e,
                &BTreeMap::from([("m1".to_string(), 1000.0), ("m2".to_string(), 1200.0)]),
            )
            .unwrap();
        assert!(exact.eval.exact_node);
        assert_eq!(exact.eval.xsec.pb().to_bits(), 0.215_f64.to_bits());
        let tot = exact.eval.unc.total().unwrap();
        assert!((tot.down - (0.031 / 0.215)).abs() < 1e-12);
        assert!((tot.up - (0.026 / 0.215)).abs() < 1e-12);

        // Off-node query on triangular grid is refused loudly with OutOfSupport.
        let off = reg.lookup(
            "susy-synth-2d:synth_glsq_tri",
            e,
            &BTreeMap::from([("m1".to_string(), 1100.0), ("m2".to_string(), 1300.0)]),
        );
        assert!(matches!(off, Err(XsecError::OutOfSupport { .. })));
    }

    #[test]
    fn fuenfundachtzig_symmetric_unc_and_short_grid_uses_linear() {
        let sym_json = r#"{
            "process_id": "synth_stop_short",
            "order": "NNLO+NNLL",
            "data": {
                "800": { "xsec_pb": 0.0326, "unc_pb": 0.0041 },
                "900": { "xsec_pb": 0.0145, "unc_pb": 0.0019 },
                "1000": { "xsec_pb": 0.00683, "unc_pb": 0.00095 }
            }
        }"#;
        let out =
            import_susy_wg_json(sym_json, "susy-sym", "2026.01", 13.0, SusyWgFormat::Auto).unwrap();
        assert!(out.pack_toml.contains("interp = \"linear\""));
        let pack = Pack::from_toml_str(&out.pack_toml, |_| None).unwrap();
        assert!(matches!(
            pack.processes[0].grid,
            ProcessGrid::Grid1D(ref g) if g.interp == InterpMethod::Linear
        ));
        let eval = pack.processes[0]
            .evaluate(&BTreeMap::from([("m1".to_string(), 900.0)]))
            .unwrap();
        let tot = eval.unc.total().unwrap();
        assert!((tot.down - (0.0019 / 0.0145)).abs() < 1e-12);
        assert!((tot.up - (0.0019 / 0.0145)).abs() < 1e-12);
    }

    #[test]
    fn hepi_multi_order_json_imports_and_roundtrips() {
        let out = import_susy_wg_json(
            HEPI_MULTI,
            "susy-hepi-synth",
            "2026.01",
            13.6,
            SusyWgFormat::Auto,
        )
        .expect("HEPi JSON imports cleanly");

        assert_eq!(out.process_count, 2);
        let pack = Pack::from_toml_str(&out.pack_toml, |k| out.tables.get(k).map(String::as_str))
            .expect("HEPi pack parses cleanly");
        assert_eq!(pack.processes.len(), 2);

        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();
        let e = SqrtSGeV::from_tev(13.6).unwrap();

        let res = reg
            .lookup(
                "susy-hepi-synth:synth_slepton_pair_nlo_nll",
                e,
                &BTreeMap::from([("m_slep".to_string(), 200.0)]),
            )
            .unwrap();
        assert!(res.eval.exact_node);
        assert_eq!(res.eval.xsec.pb().to_bits(), 0.0162_f64.to_bits());
        let tot = res.eval.unc.total().unwrap();
        assert!((tot.down - 0.032).abs() < 1e-12);
        assert!((tot.up - 0.028).abs() < 1e-12);
    }

    #[test]
    fn hepi_top_level_order_format_works() {
        let hepi_flat = r#"{
            "process": "synth_wino",
            "order": "aNNLO+NNLL",
            "unc_kind": "rel_percent",
            "data": {
                "500": { "xsec": 0.0462, "unc_up": 4.2, "unc_down": -4.8 },
                "600": { "xsec": 0.0201, "unc_up": 4.5, "unc_down": -5.1 }
            }
        }"#;
        let out = import_susy_wg_json(
            hepi_flat,
            "susy-hepi-flat",
            "2026.01",
            13.6,
            SusyWgFormat::Hepi,
        )
        .unwrap();
        let pack = Pack::from_toml_str(&out.pack_toml, |_| None).unwrap();
        assert_eq!(pack.processes.len(), 1);
        assert!(pack.processes[0].order.approx);
        let eval = pack.processes[0]
            .evaluate(&BTreeMap::from([("m1".to_string(), 500.0)]))
            .unwrap();
        let tot = eval.unc.total().unwrap();
        assert!((tot.up - 0.042).abs() < 1e-12);
        assert!((tot.down - 0.048).abs() < 1e-12);
    }

    #[test]
    fn fuenfundachtzig_negative_pdgid_list_and_2d_complete_tensor() {
        let json = r#"{
            "process_id": ["-1000024_1000022", "1000024_1000022"],
            "order": "NLO+NLL",
            "parameters": ["m_c1", "m_n1"],
            "data": {
                "100p0": {
                    "50p0": { "xsec_pb": 4.2, "unc_scale_up": 0.15, "unc_scale_down": -0.18, "unc_pdf_up": 0.10, "unc_pdf_down": -0.10 },
                    "75p0": { "xsec_pb": 3.1, "unc_scale_up": 0.12, "unc_scale_down": -0.14, "unc_pdf_up": 0.08, "unc_pdf_down": -0.08 }
                },
                "200p0": {
                    "50p0": { "xsec_pb": 0.45, "unc_scale_up": 0.02, "unc_scale_down": -0.02, "unc_pdf_up": 0.01, "unc_pdf_down": -0.01 },
                    "75p0": { "xsec_pb": 0.35, "unc_scale_up": 0.015, "unc_scale_down": -0.016, "unc_pdf_up": 0.009, "unc_pdf_down": -0.009 }
                }
            }
        }"#;
        let out =
            import_susy_wg_json(json, "susy-rect", "2026.01", 13.0, SusyWgFormat::Auto).unwrap();
        let pack = Pack::from_toml_str(&out.pack_toml, |_| None).unwrap();
        assert_eq!(pack.processes.len(), 1);
        assert!(matches!(
            pack.processes[0].grid,
            ProcessGrid::RectilinearND(_)
        ));
        let res = pack.processes[0]
            .evaluate(&BTreeMap::from([
                ("m_c1".to_string(), 100.0),
                ("m_n1".to_string(), 75.0),
            ]))
            .unwrap();
        assert!(res.exact_node);
        assert_eq!(res.xsec.pb().to_bits(), 3.1_f64.to_bits());
    }

    #[test]
    fn mixed_pb_and_rel_unc_preserves_pdf_kind_and_converts_fb_cleanly() {
        // Mixed: xsec_pb + unc_scale_*_pb + unc_pdf_*_rel -> must NOT discard kind_pdf!
        let mixed_json = r#"{
            "process_id": "synth_mixed_kind",
            "order": "NLO+NLL",
            "parameters": [["m_slep"]],
            "data": {
                "200p0": { "xsec_pb": 10.0, "unc_scale_down_pb": -0.5, "unc_scale_up_pb": 0.4, "unc_pdf_down_rel": -0.025, "unc_pdf_up_rel": 0.030 },
                "300p0": { "xsec_pb": 2.0, "unc_scale_down_pb": -0.1, "unc_scale_up_pb": 0.08, "unc_pdf_down_rel": -0.030, "unc_pdf_up_rel": 0.035 }
            }
        }"#;
        let out = import_susy_wg_json(
            mixed_json,
            "susy-mixed",
            "2026.01",
            13.0,
            SusyWgFormat::Auto,
        )
        .unwrap();
        let pack = Pack::from_toml_str(&out.pack_toml, |_| None).unwrap();
        assert_eq!(pack.processes[0].axis_names(), vec!["m_slep"]);
        let eval = pack.processes[0]
            .evaluate(&BTreeMap::from([("m_slep".to_string(), 200.0)]))
            .unwrap();
        assert!((eval.unc.components["scale"].down - 0.05).abs() < 1e-12);
        assert!((eval.unc.components["scale"].up - 0.04).abs() < 1e-12);
        assert!((eval.unc.components["pdf"].down - 0.025).abs() < 1e-12);
        assert!((eval.unc.components["pdf"].up - 0.030).abs() < 1e-12);

        // Mixed units: xsec_pb paired with unc_fb / unc_scale_*_fb converts fb -> pb!
        let fb_unc_json = r#"{
            "process_id": "synth_fb_unc",
            "order": "NLO+NLL",
            "parameters": ["m_stop"],
            "data": {
                "500": { "xsec_pb": 2.0, "unc_fb": 100.0 },
                "600": { "xsec_pb": 1.0, "unc_fb": 60.0 }
            }
        }"#;
        let out_fb = import_susy_wg_json(
            fb_unc_json,
            "susy-fb-unc",
            "2026.01",
            13.0,
            SusyWgFormat::Fuenfundachtzig,
        )
        .unwrap();
        let pack_fb = Pack::from_toml_str(&out_fb.pack_toml, |_| None).unwrap();
        let eval_fb = pack_fb.processes[0]
            .evaluate(&BTreeMap::from([("m_stop".to_string(), 500.0)]))
            .unwrap();
        let tot = eval_fb.unc.total().unwrap();
        // 100 fb / 2.0 pb = 0.1 pb / 2.0 pb = 0.05 (NOT 50.0!)
        assert!((tot.down - 0.05).abs() < 1e-12);
        assert!((tot.up - 0.05).abs() < 1e-12);
    }

    #[test]
    fn scale_only_leaves_are_preserved_not_dropped() {
        let scale_only_json = r#"{
            "process_id": "synth_scale_only",
            "order": "NLO",
            "parameters": ["m_gl"],
            "data": {
                "1000": { "xsec_pb": 0.40, "unc_scale_down_fb": -40.0, "unc_scale_up_fb": 32.0 },
                "1200": { "xsec_pb": 0.10, "unc_scale_down_fb": -12.0, "unc_scale_up_fb": 9.0 }
            }
        }"#;
        let out = import_susy_wg_json(
            scale_only_json,
            "susy-scale-only",
            "2026.01",
            13.0,
            SusyWgFormat::Auto,
        )
        .unwrap();
        let pack = Pack::from_toml_str(&out.pack_toml, |_| None).unwrap();
        let eval = pack.processes[0]
            .evaluate(&BTreeMap::from([("m_gl".to_string(), 1000.0)]))
            .unwrap();
        assert!(eval.unc.components.contains_key("scale"));
        // 40 fb / 0.40 pb = 0.04 pb / 0.40 pb = 0.10
        assert!((eval.unc.components["scale"].down - 0.10).abs() < 1e-12);
        assert!((eval.unc.components["scale"].up - 0.08).abs() < 1e-12);
    }

    #[test]
    fn embedded_energy_mismatch_is_rejected() {
        let json_13 = r#"{
            "process_id": "synth_e13",
            "energy_GeV": 13000,
            "data": { "500": { "xsec_pb": 1.0, "unc_pb": 0.1 } }
        }"#;
        assert!(
            import_susy_wg_json(json_13, "susy-e", "2026.01", 13.0, SusyWgFormat::Auto).is_ok()
        );
        assert!(matches!(
            import_susy_wg_json(json_13, "susy-e", "2026.01", 13.6, SusyWgFormat::Auto),
            Err(XsecError::InvalidImport {
                format: "susy-wg",
                ..
            })
        ));

        let json_ecom = r#"{
            "process_id": "synth_ecom",
            "Ecom [GeV]": 13600,
            "data": { "500": { "xsec_pb": 1.0, "unc_pb": 0.1 } }
        }"#;
        assert!(
            import_susy_wg_json(json_ecom, "susy-e", "2026.01", 13.6, SusyWgFormat::Auto).is_ok()
        );
        assert!(matches!(
            import_susy_wg_json(json_ecom, "susy-e", "2026.01", 13.0, SusyWgFormat::Auto),
            Err(XsecError::InvalidImport {
                format: "susy-wg",
                ..
            })
        ));
    }

    #[test]
    fn susy_wg_rejects_unknown_top_level_units() {
        for bad_unit in ["ab", "barn", "foo", "ub", ""] {
            let json = format!(
                r#"{{
                    "process": "synth_bad_unit",
                    "unit": "{bad_unit}",
                    "data": {{ "500": {{ "xsec": 1.0, "unc_rel": 0.05 }} }}
                }}"#
            );
            assert!(
                matches!(
                    import_susy_wg_json(&json, "susy-unit", "2026.01", 13.0, SusyWgFormat::Auto),
                    Err(XsecError::InvalidImport {
                        format: "susy-wg",
                        ..
                    })
                ),
                "unit '{bad_unit}' must be rejected loudly instead of defaulting to pb"
            );
        }
    }

    #[test]
    fn susy_wg_skips_bare_nan_null_and_nonpositive_points_with_warnings() {
        let partial_json = r#"{
            "process_id": "synth_stop_partial_nan",
            "order": "NNLO+NNLL",
            "parameters": ["m_stop"],
            "data": {
                "500p0": { "xsec_pb": NaN, "unc_pb": NaN },
                "600p0": { "xsec_pb": "NaN", "unc_pb": 0.01 },
                "700p0": { "xsec_pb": null, "unc_pb": null },
                "800p0": { "xsec_pb": 0.0, "unc_pb": 0.0 },
                "900p0": { "xsec_pb": -0.002, "unc_pb": 0.0005 },
                "1000p0": { "xsec_pb": 0.00683, "unc_pb": NaN },
                "1100p0": { "xsec_pb": 0.00335, "unc_pb": 0.00048 },
                "1200p0": { "xsec_pb": 0.00171, "unc_pb": 0.00026 },
                "1300p0": null
            }
        }"#;

        let meta = ImportMeta::from_content("stop_13TeV.json", partial_json);
        let out = import_susy_wg_json_with_meta(
            partial_json,
            "susy-partial",
            "2026.01",
            13.0,
            SusyWgFormat::Auto,
            &meta,
        )
        .expect("partial NaN/zero/null SUSY-WG JSON imports surviving points cleanly");

        assert_eq!(out.process_count, 1);
        assert_eq!(out.skipped_points, 7);
        assert_eq!(out.warnings.len(), 7);

        let pack = Pack::from_toml_str(&out.pack_toml, |k| out.tables.get(k).map(String::as_str))
            .expect("emitted partial-skip pack round-trips cleanly");
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert_eq!(
            pack.processes[0].origin,
            Some(EntryOrigin::Imported {
                file: "stop_13TeV.json".to_string(),
                sha256: meta.input_sha256,
                location: "format=fuenfundachtzig, process=synth_stop_partial_nan".to_string(),
                importer: "susy-wg".to_string(),
                transform: Some(
                    "uncertainties normalized to positive relative fractions".to_string()
                ),
            })
        );
        let eval = pack.processes[0]
            .evaluate(&BTreeMap::from([("m_stop".to_string(), 1100.0)]))
            .unwrap();
        assert!(eval.exact_node);
        assert_eq!(eval.xsec.pb().to_bits(), 0.00335_f64.to_bits());

        // If ZERO valid points remain, importer MUST still error loudly!
        let all_invalid = r#"{
            "process_id": "synth_all_nan",
            "data": {
                "500p0": { "xsec_pb": NaN, "unc_pb": NaN },
                "600p0": { "xsec_pb": 0.0, "unc_pb": 0.0 }
            }
        }"#;
        assert!(matches!(
            import_susy_wg_json(
                all_invalid,
                "susy-empty",
                "2026.01",
                13.0,
                SusyWgFormat::Auto
            ),
            Err(XsecError::InvalidImport {
                format: "susy-wg",
                ..
            })
        ));
    }

    #[test]
    fn susy_wg_partial_nan_fixture_roundtrips_pchip() {
        const PARTIAL_NAN_FIXTURE: &str =
            include_str!("../../tests/fixtures/susy_wg_fuenf_partial_nan.json");
        let meta = ImportMeta::from_content("susy_wg_fuenf_partial_nan.json", PARTIAL_NAN_FIXTURE);
        let out = import_susy_wg_json_with_meta(
            PARTIAL_NAN_FIXTURE,
            "susy-partial-fix",
            "2026.01",
            13.0,
            SusyWgFormat::Auto,
            &meta,
        )
        .expect("partial NaN fixture imports cleanly");
        assert_eq!(out.process_count, 1);
        assert_eq!(out.skipped_points, 4);
        assert_eq!(out.warnings.len(), 4);

        let pack = Pack::from_toml_str(&out.pack_toml, |k| out.tables.get(k).map(String::as_str))
            .expect("partial NaN pack round-trips cleanly");
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert!(matches!(
            pack.processes[0].grid,
            ProcessGrid::Grid1D(ref g) if g.interp == InterpMethod::Pchip
        ));
        let eval = pack.processes[0]
            .evaluate(&BTreeMap::from([("m_stop".to_string(), 900.0)]))
            .unwrap();
        assert!(eval.exact_node);
        assert_eq!(eval.xsec.pb().to_bits(), 0.0145_f64.to_bits());
    }
}
