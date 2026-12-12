use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::import::{
    format_order_inline_toml, format_toml_f64, parse_order_label, sanitize_slug, toml_quote,
    validate_import_meta, write_imported_origin_toml, ImportMeta,
};
use crate::process::{validate_slug, AxisScale, MassMeV, Order, SqrtSGeV};
use crate::unc::UncKind;
use crate::units::XsecUnit;

/// Maximum number of grid rows emitted inline in `pack.toml`; larger grids emit relative CSV tables.
const INLINE_POINT_LIMIT: usize = 16;

/// Supported offline SUSY cross-section working group JSON formats.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SusyWgFormat {
    Auto,
    Fuenfundachtzig,
    Hepi,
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
    validate_slug(pack_id)?;
    SqrtSGeV::from_tev(sqrt_s_tev)?;
    validate_import_meta(meta, "susy-wg")?;
    if edition.trim().is_empty() {
        return Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: "edition cannot be empty".to_string(),
        });
    }

    let sanitized = sanitize_bare_nonfinite_json(input);
    let root: serde_json::Value = serde_json::from_str(&sanitized)?;
    let root_objs: Vec<&serde_json::Map<String, serde_json::Value>> = match &root {
        serde_json::Value::Object(map) => vec![map],
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                return Err(XsecError::InvalidImport {
                    format: "susy-wg",
                    reason: "input JSON array is empty".to_string(),
                });
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item.as_object().ok_or_else(|| XsecError::InvalidImport {
                    format: "susy-wg",
                    reason: "expected JSON objects in top-level array".to_string(),
                })?;
                out.push(obj);
            }
            out
        }
        _ => {
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: "expected top-level JSON object or array of objects".to_string(),
            });
        }
    };

    let mut processes: Vec<ParsedSusyProcess> = Vec::new();
    let mut skipped_points = 0usize;
    let mut warnings: Vec<String> = Vec::new();
    for (idx, obj) in root_objs.iter().enumerate() {
        check_embedded_energy(obj, sqrt_s_tev)?;
        let detected = match format {
            SusyWgFormat::Auto => detect_format(obj)?,
            other => other,
        };
        match detected {
            SusyWgFormat::Fuenfundachtzig => {
                processes.push(parse_fuenfundachtzig(
                    obj,
                    idx,
                    &mut skipped_points,
                    &mut warnings,
                )?);
            }
            SusyWgFormat::Hepi => {
                processes.extend(parse_hepi(obj, idx, &mut skipped_points, &mut warnings)?);
            }
            SusyWgFormat::Auto => unreachable!(),
        }
    }

    if processes.is_empty() {
        return Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: "no SUSY cross-section processes extracted from JSON".to_string(),
        });
    }

    emit_susy_pack(
        pack_id,
        edition,
        sqrt_s_tev,
        &processes,
        meta,
        skipped_points,
        warnings,
    )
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
    let mut out = String::with_capacity(input.len() + 32);
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut chunk_start = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        let prev_is_ident = i > 0 && is_json_ident_byte(bytes[i - 1]);
        if !prev_is_ident {
            let mut matched_tok: Option<&str> = None;
            for &tok in TOKENS {
                let end = i + tok.len();
                if end <= bytes.len() && &bytes[i..end] == tok.as_bytes() {
                    let next_is_ident = end < bytes.len() && is_json_ident_byte(bytes[end]);
                    if !next_is_ident {
                        matched_tok = Some(tok);
                        break;
                    }
                }
            }
            if let Some(tok) = matched_tok {
                out.push_str(&input[chunk_start..i]);
                out.push('"');
                out.push_str(tok);
                out.push('"');
                i += tok.len();
                chunk_start = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[chunk_start..]);
    Cow::Owned(out)
}

fn is_json_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.')
}

#[derive(Debug, Clone)]
struct ParsedAxis {
    name: String,
    unit: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UncSchema {
    None,
    /// Single symmetric or asymmetric total uncertainty (`total_down`, `total_up`, `total_rule = "given"`).
    Total,
    /// Scale-only uncertainty (`scale_down`, `scale_up`, `total_rule = "quadrature"`).
    ScaleOnly,
    /// Split `scale` + `pdf` (`scale_down`, `scale_up`, `pdf_down`, `pdf_up`, `total_rule = "quadrature"`).
    SplitScalePdf,
    /// Split `scale` + `pdf_alphas` (`scale_down`, `scale_up`, `pdf_alphas_down`, `pdf_alphas_up`).
    SplitScalePdfAlphas,
}

#[derive(Debug, Clone)]
struct ParsedPoint {
    coords_mev: Vec<MassMeV>,
    xsec: f64,
    unc_values: Vec<f64>,
}

#[derive(Debug, Clone)]
struct ParsedSusyProcess {
    slug: String,
    raw_ids: Vec<String>,
    order: Order,
    unit: XsecUnit,
    axes: Vec<ParsedAxis>,
    unc_schema: UncSchema,
    unc_kind: UncKind,
    points: Vec<ParsedPoint>,
    source_format: &'static str,
}

fn detect_format(obj: &serde_json::Map<String, serde_json::Value>) -> Result<SusyWgFormat> {
    let data = obj
        .get("data")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| XsecError::InvalidImport {
            format: "susy-wg",
            reason: "missing 'data' object in SUSY-WG JSON".to_string(),
        })?;
    if data.is_empty() {
        return Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: "'data' object is empty".to_string(),
        });
    }

    if has_order_keyed_leaves(data) {
        return Ok(SusyWgFormat::Hepi);
    }

    // Check first leaf datum fields.
    if let Some(leaf) = find_first_leaf_object(data) {
        if leaf.contains_key("xsec_pb")
            || leaf.contains_key("unc_pb")
            || leaf.contains_key("unc_up_pb")
            || leaf.contains_key("unc_down_pb")
            || leaf.contains_key("unc_scale_up_pb")
        {
            return Ok(SusyWgFormat::Fuenfundachtzig);
        }
        if leaf.contains_key("xsec")
            || leaf.contains_key("central")
            || leaf.contains_key("mean")
            || leaf.contains_key("unc_rel")
            || leaf.contains_key("unc_up_rel")
            || leaf.contains_key("unc_down_rel")
        {
            return Ok(SusyWgFormat::Hepi);
        }
    }

    if obj.contains_key("process_id") {
        return Ok(SusyWgFormat::Fuenfundachtzig);
    }
    Ok(SusyWgFormat::Hepi)
}

fn is_order_key(k: &str) -> bool {
    let lc = k.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "lo" | "nlo"
            | "nnlo"
            | "n3lo"
            | "nlo+nll"
            | "nlo_nll"
            | "nnlo+nnll"
            | "nnlo_nnll"
            | "annlo+nnll"
            | "annlo_nnll"
            | "lo+ll"
            | "nlo+nll+ew"
            | "nnlo+nnll+ew"
            | "nlo_plus_nll"
            | "nnlo_plus_nnll"
    ) || ((lc.contains("nlo") || lc.contains("nnlo") || lc.starts_with("lo+"))
        && (lc.contains("nll") || lc.contains("ew") || lc.contains('+')))
}

fn has_order_keyed_leaves(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    for (k, v) in map {
        if is_order_key(k) {
            return true;
        }
        if let Some(sub) = v.as_object() {
            if sub.keys().any(|sk| is_order_key(sk)) {
                return true;
            }
            if !is_datum_leaf(sub) && has_order_keyed_leaves(sub) {
                return true;
            }
        }
    }
    false
}

fn is_datum_leaf(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    map.contains_key("xsec_pb")
        || map.contains_key("xsec_fb")
        || map.contains_key("xsec")
        || map.contains_key("value")
        || map.contains_key("central")
        || map.contains_key("mean")
}

fn find_first_leaf_object(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<&serde_json::Map<String, serde_json::Value>> {
    for v in map.values() {
        if let Some(sub) = v.as_object() {
            if is_datum_leaf(sub) {
                return Some(sub);
            }
            if let Some(found) = find_first_leaf_object(sub) {
                return Some(found);
            }
        }
    }
    None
}

fn extract_process_ids(
    obj: &serde_json::Map<String, serde_json::Value>,
    fallback_idx: usize,
) -> (String, Vec<String>) {
    let raw_ids: Vec<String> = match obj.get("process_id") {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(str::to_string)
            .collect(),
        _ => {
            let single = obj
                .get("process")
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("id"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match single {
                Some(s) => vec![s.to_string()],
                None => vec![format!("susy_proc_{fallback_idx}")],
            }
        }
    };

    let primary = raw_ids
        .first()
        .map(|s| sanitize_slug(s, "susy"))
        .unwrap_or_else(|| format!("susy_proc_{fallback_idx}"));
    (primary, raw_ids)
}

fn check_embedded_energy(
    obj: &serde_json::Map<String, serde_json::Value>,
    expected_sqrt_s_tev: f64,
) -> Result<()> {
    let embedded_tev = extract_embedded_energy_tev(obj)?;
    if let Some((key, found_tev)) = embedded_tev {
        let rel_diff =
            (found_tev - expected_sqrt_s_tev).abs() / expected_sqrt_s_tev.abs().max(1e-12);
        if rel_diff > 0.01 {
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!(
                    "embedded energy '{key}' ({found_tev} TeV) disagrees with caller sqrt_s_tev={expected_sqrt_s_tev} TeV by {:.2}%",
                    rel_diff * 100.0
                ),
            });
        }
    }
    Ok(())
}

fn extract_embedded_energy_tev(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<(&str, f64)>> {
    let gev_keys = [
        "energy_GeV",
        "energy_gev",
        "Ecom [GeV]",
        "ecom_GeV",
        "ecom_gev",
        "sqrt_s_GeV",
        "sqrt_s_gev",
    ];
    for &key in &gev_keys {
        if let Some(val) = obj.get(key) {
            if let Some(tev) = parse_energy_value_to_tev(val, Some(false))? {
                return Ok(Some((key, tev)));
            }
        }
    }

    let tev_keys = [
        "energy_TeV",
        "energy_tev",
        "Ecom [TeV]",
        "ecom_TeV",
        "ecom_tev",
        "sqrt_s_TeV",
        "sqrt_s_tev",
    ];
    for &key in &tev_keys {
        if let Some(val) = obj.get(key) {
            if let Some(tev) = parse_energy_value_to_tev(val, Some(true))? {
                return Ok(Some((key, tev)));
            }
        }
    }

    for &key in &["energy", "Ecom", "ecom"] {
        if let Some(val) = obj.get(key) {
            if let Some(tev) = parse_energy_value_to_tev(val, None)? {
                return Ok(Some((key, tev)));
            }
        }
    }

    Ok(None)
}

fn parse_energy_value_to_tev(
    val: &serde_json::Value,
    assume_tev: Option<bool>,
) -> Result<Option<f64>> {
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => {
            let v = n.as_f64().ok_or_else(|| XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!("non-representable energy value '{n}'"),
            })?;
            if !v.is_finite() || v <= 0.0 {
                return Err(XsecError::InvalidImport {
                    format: "susy-wg",
                    reason: format!("invalid embedded energy value '{v}'"),
                });
            }
            let tev = match assume_tev {
                Some(true) => v,
                Some(false) => v / 1000.0,
                None => {
                    if v >= 500.0 {
                        v / 1000.0
                    } else {
                        v
                    }
                }
            };
            Ok(Some(tev))
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let lc = trimmed.to_ascii_lowercase();
            let (num_str, is_tev) = if lc.ends_with("tev") {
                let split = trimmed.len() - 3;
                (trimmed[..split].trim(), Some(true))
            } else if lc.ends_with("gev") {
                let split = trimmed.len() - 3;
                (trimmed[..split].trim(), Some(false))
            } else {
                (trimmed, assume_tev)
            };
            let v: f64 = num_str.parse().map_err(|_| XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!("cannot parse embedded energy '{trimmed}'"),
            })?;
            if !v.is_finite() || v <= 0.0 {
                return Err(XsecError::InvalidImport {
                    format: "susy-wg",
                    reason: format!("invalid embedded energy '{trimmed}'"),
                });
            }
            let tev = match is_tev {
                Some(true) => v,
                Some(false) => v / 1000.0,
                None => {
                    if v >= 500.0 {
                        v / 1000.0
                    } else {
                        v
                    }
                }
            };
            Ok(Some(tev))
        }
        other => Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: format!("unexpected JSON type for embedded energy: {other}"),
        }),
    }
}

fn parse_parameters(
    obj: &serde_json::Map<String, serde_json::Value>,
    ndim: usize,
) -> Vec<ParsedAxis> {
    let Some(serde_json::Value::Array(arr)) = obj.get("parameters") else {
        return Vec::new();
    };

    // Handle nested list-of-lists used in real `fuenfundachtzig/xsec` files:
    // - `[["m_slep"]]` -> 1D axis `m_slep`
    // - `[["m_gl"], ["m_sq"]]` -> 2D axes `m_gl`, `m_sq`
    // - `[["m_gl", "m_sq"]]` on 2D data -> flatten to `m_gl`, `m_sq`
    // - `[["m_c1", "m_n2"]]` on 1D degenerate-mass data -> 1D axis `m_c1`
    if arr.len() == 1 {
        if let Some(serde_json::Value::Array(inner)) = arr.first() {
            if ndim > 1 && inner.len() == ndim {
                return parse_parameter_slice(inner);
            }
        }
    }

    parse_parameter_slice(arr)
}

fn parse_parameter_slice(arr: &[serde_json::Value]) -> Vec<ParsedAxis> {
    let mut axes = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        if let Some(axis) = parse_parameter_item(item, idx) {
            axes.push(axis);
        }
    }
    axes
}

fn parse_parameter_item(item: &serde_json::Value, idx: usize) -> Option<ParsedAxis> {
    match item {
        serde_json::Value::String(name) if !name.trim().is_empty() => Some(ParsedAxis {
            name: sanitize_slug(name.trim(), &format!("m{}", idx + 1)),
            unit: Some("GeV".to_string()),
        }),
        serde_json::Value::Object(m) => {
            let raw_name = m
                .get("name")
                .or_else(|| m.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let name = if raw_name.trim().is_empty() {
                format!("m{}", idx + 1)
            } else {
                sanitize_slug(raw_name.trim(), &format!("m{}", idx + 1))
            };
            let unit = m
                .get("unit")
                .and_then(serde_json::Value::as_str)
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .or_else(|| Some("GeV".to_string()));
            Some(ParsedAxis { name, unit })
        }
        serde_json::Value::Array(inner) => {
            inner.iter().find_map(|sub| parse_parameter_item(sub, idx))
        }
        _ => None,
    }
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

enum ParsedFloat {
    Finite(f64),
    InvalidPoint(String),
}

fn parse_point_f64(val: &serde_json::Value, field: &str) -> Result<ParsedFloat> {
    match val {
        serde_json::Value::Null => Ok(ParsedFloat::InvalidPoint(format!("{field}=null"))),
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(v) if v.is_finite() => Ok(ParsedFloat::Finite(v)),
            _ => Ok(ParsedFloat::InvalidPoint(format!("{field}={n}"))),
        },
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            let lc = trimmed.to_ascii_lowercase();
            if matches!(
                lc.as_str(),
                "" | "nan"
                    | "+nan"
                    | "-nan"
                    | "inf"
                    | "+inf"
                    | "-inf"
                    | "infinity"
                    | "+infinity"
                    | "-infinity"
                    | "null"
                    | "none"
                    | "n/a"
                    | "na"
                    | "-"
            ) {
                return Ok(ParsedFloat::InvalidPoint(format!("{field}='{trimmed}'")));
            }
            let v = trimmed
                .parse::<f64>()
                .map_err(|_| XsecError::InvalidImport {
                    format: "susy-wg",
                    reason: format!("cannot parse '{s}' as float in '{field}'"),
                })?;
            if !v.is_finite() {
                Ok(ParsedFloat::InvalidPoint(format!("{field}='{trimmed}'")))
            } else {
                Ok(ParsedFloat::Finite(v))
            }
        }
        other => Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: format!("expected numeric value for '{field}', got {other}"),
        }),
    }
}

fn parse_top_level_unit(obj: &serde_json::Map<String, serde_json::Value>) -> Result<XsecUnit> {
    let Some(val) = obj.get("unit").or_else(|| obj.get("xsec_unit")) else {
        return Ok(XsecUnit::Pb);
    };
    match val {
        serde_json::Value::Null => Ok(XsecUnit::Pb),
        serde_json::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "pb" => Ok(XsecUnit::Pb),
            "fb" => Ok(XsecUnit::Fb),
            "nb" => Ok(XsecUnit::Nb),
            "mb" => Ok(XsecUnit::Mb),
            other => Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!(
                    "unrecognized cross-section unit '{other}' (expected pb, fb, nb, or mb)"
                ),
            }),
        },
        other => Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: format!("expected cross-section unit string (pb, fb, nb, or mb), got {other}"),
        }),
    }
}

fn parse_unc_kind_hint(obj: &serde_json::Map<String, serde_json::Value>) -> Option<UncKind> {
    let hint = obj
        .get("unc_kind")
        .or_else(|| obj.get("uncertainty_type"))
        .or_else(|| obj.get("unc_type"))
        .and_then(serde_json::Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    match hint.as_str() {
        "rel" | "relative" => Some(UncKind::Rel),
        "rel_percent" | "percent" | "%" => Some(UncKind::RelPercent),
        "abs" | "absolute" | "pb" | "fb" => Some(UncKind::Abs),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
enum FieldUncUnit {
    Rel,
    RelPercent,
    AbsSameUnit,
    AbsUnit(XsecUnit),
}

impl FieldUncUnit {
    fn from_hint(hint: Option<UncKind>) -> Self {
        match hint {
            Some(UncKind::Rel) => Self::Rel,
            Some(UncKind::RelPercent) => Self::RelPercent,
            Some(UncKind::Abs) | None => Self::AbsSameUnit,
        }
    }

    fn to_rel(self, mag: f64, xsec: f64, xsec_unit: XsecUnit) -> f64 {
        match self {
            Self::Rel => mag,
            Self::RelPercent => mag * 0.01,
            Self::AbsSameUnit => mag / xsec,
            Self::AbsUnit(u) => (mag * u.to_pb_factor()) / (xsec * xsec_unit.to_pb_factor()),
        }
    }
}

struct ExtractedDatum {
    xsec: f64,
    unit: XsecUnit,
    schema: UncSchema,
    kind: UncKind,
    unc_values: Vec<f64>,
}

enum DatumOutcome {
    Valid(ExtractedDatum),
    Skipped(String),
}

enum PairOutcome {
    Present(f64, f64),
    InvalidPoint(String),
    Absent,
}

fn extract_datum_from_value(
    val: &serde_json::Value,
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
) -> Result<DatumOutcome> {
    let default_field_unit = FieldUncUnit::from_hint(default_unc_kind);
    match val {
        serde_json::Value::Null => Ok(DatumOutcome::Skipped("null grid point".to_string())),
        serde_json::Value::Number(_) | serde_json::Value::String(_) => {
            let xsec = match parse_point_f64(val, "xsec")? {
                ParsedFloat::Finite(v) => v,
                ParsedFloat::InvalidPoint(reason) => return Ok(DatumOutcome::Skipped(reason)),
            };
            if xsec <= 0.0 {
                return Ok(DatumOutcome::Skipped(format!(
                    "non-positive cross section xsec={xsec}"
                )));
            }
            Ok(DatumOutcome::Valid(ExtractedDatum {
                xsec,
                unit: default_unit,
                schema: UncSchema::None,
                kind: UncKind::Rel,
                unc_values: Vec::new(),
            }))
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() || arr.len() > 3 {
                return Err(XsecError::InvalidImport {
                    format: "susy-wg",
                    reason: format!(
                        "expected [xsec], [xsec, unc], or [xsec, down, up], got len {}",
                        arr.len()
                    ),
                });
            }
            let xsec = match parse_point_f64(&arr[0], "xsec")? {
                ParsedFloat::Finite(v) => v,
                ParsedFloat::InvalidPoint(reason) => return Ok(DatumOutcome::Skipped(reason)),
            };
            if xsec <= 0.0 {
                return Ok(DatumOutcome::Skipped(format!(
                    "non-positive cross section xsec={xsec}"
                )));
            }
            match arr.len() {
                1 => Ok(DatumOutcome::Valid(ExtractedDatum {
                    xsec,
                    unit: default_unit,
                    schema: UncSchema::None,
                    kind: UncKind::Rel,
                    unc_values: Vec::new(),
                })),
                2 => {
                    let raw_u = match parse_point_f64(&arr[1], "unc")? {
                        ParsedFloat::Finite(v) => v.abs(),
                        ParsedFloat::InvalidPoint(reason) => {
                            return Ok(DatumOutcome::Skipped(reason))
                        }
                    };
                    let u = default_field_unit.to_rel(raw_u, xsec, default_unit);
                    Ok(DatumOutcome::Valid(ExtractedDatum {
                        xsec,
                        unit: default_unit,
                        schema: UncSchema::Total,
                        kind: UncKind::Rel,
                        unc_values: vec![u, u],
                    }))
                }
                3 => {
                    let raw_dn = match parse_point_f64(&arr[1], "unc_down")? {
                        ParsedFloat::Finite(v) => v.abs(),
                        ParsedFloat::InvalidPoint(reason) => {
                            return Ok(DatumOutcome::Skipped(reason))
                        }
                    };
                    let raw_up = match parse_point_f64(&arr[2], "unc_up")? {
                        ParsedFloat::Finite(v) => v.abs(),
                        ParsedFloat::InvalidPoint(reason) => {
                            return Ok(DatumOutcome::Skipped(reason))
                        }
                    };
                    let dn = default_field_unit.to_rel(raw_dn, xsec, default_unit);
                    let up = default_field_unit.to_rel(raw_up, xsec, default_unit);
                    Ok(DatumOutcome::Valid(ExtractedDatum {
                        xsec,
                        unit: default_unit,
                        schema: UncSchema::Total,
                        kind: UncKind::Rel,
                        unc_values: vec![dn, up],
                    }))
                }
                _ => unreachable!(),
            }
        }
        serde_json::Value::Object(map) => {
            extract_datum_from_object(map, default_unit, default_unc_kind)
        }
        other => Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: format!("unexpected datum JSON type: {other}"),
        }),
    }
}

fn extract_datum_from_object(
    map: &serde_json::Map<String, serde_json::Value>,
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
) -> Result<DatumOutcome> {
    let (xsec_val, xsec_field, unit) = if let Some(v) = map.get("xsec_pb") {
        (v, "xsec_pb", XsecUnit::Pb)
    } else if let Some(v) = map.get("xsec_fb") {
        (v, "xsec_fb", XsecUnit::Fb)
    } else if let Some(v) = map
        .get("xsec")
        .or_else(|| map.get("value"))
        .or_else(|| map.get("central"))
        .or_else(|| map.get("mean"))
    {
        (v, "xsec", default_unit)
    } else {
        return Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: "datum object missing xsec_pb / xsec_fb / xsec / value".to_string(),
        });
    };

    let xsec = match parse_point_f64(xsec_val, xsec_field)? {
        ParsedFloat::Finite(v) => v,
        ParsedFloat::InvalidPoint(reason) => return Ok(DatumOutcome::Skipped(reason)),
    };

    if xsec <= 0.0 {
        return Ok(DatumOutcome::Skipped(format!(
            "non-positive cross section {xsec_field}={xsec}"
        )));
    }

    let default_field_unit = FieldUncUnit::from_hint(default_unc_kind);

    // Schema 3: Split scale + PDF (or scale + pdf_alphas), normalizing every component explicitly to UncKind::Rel!
    let scale_pair = match extract_rel_pair(
        map,
        xsec,
        unit,
        &[
            (
                "unc_scale_down_pb",
                "unc_scale_up_pb",
                FieldUncUnit::AbsUnit(XsecUnit::Pb),
            ),
            (
                "unc_scale_down_fb",
                "unc_scale_up_fb",
                FieldUncUnit::AbsUnit(XsecUnit::Fb),
            ),
            (
                "unc_scale_down_nb",
                "unc_scale_up_nb",
                FieldUncUnit::AbsUnit(XsecUnit::Nb),
            ),
            (
                "unc_scale_down_mb",
                "unc_scale_up_mb",
                FieldUncUnit::AbsUnit(XsecUnit::Mb),
            ),
            ("unc_scale_down_rel", "unc_scale_up_rel", FieldUncUnit::Rel),
            (
                "unc_scale_down_pct",
                "unc_scale_up_pct",
                FieldUncUnit::RelPercent,
            ),
            (
                "unc_scale_down_percent",
                "unc_scale_up_percent",
                FieldUncUnit::RelPercent,
            ),
            ("scale_down_rel", "scale_up_rel", FieldUncUnit::Rel),
            (
                "scale_down_pb",
                "scale_up_pb",
                FieldUncUnit::AbsUnit(XsecUnit::Pb),
            ),
            (
                "scale_down_fb",
                "scale_up_fb",
                FieldUncUnit::AbsUnit(XsecUnit::Fb),
            ),
            ("unc_scale_down", "unc_scale_up", default_field_unit),
            ("scale_down", "scale_up", default_field_unit),
        ],
        &[
            ("unc_scale_pb", FieldUncUnit::AbsUnit(XsecUnit::Pb)),
            ("unc_scale_fb", FieldUncUnit::AbsUnit(XsecUnit::Fb)),
            ("unc_scale_rel", FieldUncUnit::Rel),
            ("unc_scale_pct", FieldUncUnit::RelPercent),
            ("unc_scale_percent", FieldUncUnit::RelPercent),
            ("unc_scale", default_field_unit),
            ("scale", default_field_unit),
        ],
    )? {
        PairOutcome::Present(dn, up) => Some((dn, up)),
        PairOutcome::InvalidPoint(reason) => return Ok(DatumOutcome::Skipped(reason)),
        PairOutcome::Absent => None,
    };

    if let Some((sd, su)) = scale_pair {
        match extract_rel_pair(
            map,
            xsec,
            unit,
            &[
                (
                    "unc_pdfas_down_pb",
                    "unc_pdfas_up_pb",
                    FieldUncUnit::AbsUnit(XsecUnit::Pb),
                ),
                (
                    "unc_pdfas_down_fb",
                    "unc_pdfas_up_fb",
                    FieldUncUnit::AbsUnit(XsecUnit::Fb),
                ),
                (
                    "unc_pdf_alphas_down_pb",
                    "unc_pdf_alphas_up_pb",
                    FieldUncUnit::AbsUnit(XsecUnit::Pb),
                ),
                (
                    "unc_pdf_alphas_down_fb",
                    "unc_pdf_alphas_up_fb",
                    FieldUncUnit::AbsUnit(XsecUnit::Fb),
                ),
                ("unc_pdfas_down_rel", "unc_pdfas_up_rel", FieldUncUnit::Rel),
                (
                    "unc_pdf_alphas_down_rel",
                    "unc_pdf_alphas_up_rel",
                    FieldUncUnit::Rel,
                ),
                (
                    "unc_pdfas_down_pct",
                    "unc_pdfas_up_pct",
                    FieldUncUnit::RelPercent,
                ),
                (
                    "unc_pdfas_down_percent",
                    "unc_pdfas_up_percent",
                    FieldUncUnit::RelPercent,
                ),
                ("pdf_alphas_down", "pdf_alphas_up", default_field_unit),
            ],
            &[
                ("unc_pdfas_pb", FieldUncUnit::AbsUnit(XsecUnit::Pb)),
                ("unc_pdfas_fb", FieldUncUnit::AbsUnit(XsecUnit::Fb)),
                ("unc_pdf_alphas_pb", FieldUncUnit::AbsUnit(XsecUnit::Pb)),
                ("unc_pdf_alphas_fb", FieldUncUnit::AbsUnit(XsecUnit::Fb)),
                ("unc_pdfas_rel", FieldUncUnit::Rel),
                ("unc_pdf_alphas_rel", FieldUncUnit::Rel),
                ("unc_pdfas_pct", FieldUncUnit::RelPercent),
                ("unc_pdfas_percent", FieldUncUnit::RelPercent),
                ("unc_pdfas", default_field_unit),
            ],
        )? {
            PairOutcome::Present(pd, pu) => {
                return Ok(DatumOutcome::Valid(ExtractedDatum {
                    xsec,
                    unit,
                    schema: UncSchema::SplitScalePdfAlphas,
                    kind: UncKind::Rel,
                    unc_values: vec![sd, su, pd, pu],
                }));
            }
            PairOutcome::InvalidPoint(reason) => return Ok(DatumOutcome::Skipped(reason)),
            PairOutcome::Absent => {}
        }
        match extract_rel_pair(
            map,
            xsec,
            unit,
            &[
                (
                    "unc_pdf_down_pb",
                    "unc_pdf_up_pb",
                    FieldUncUnit::AbsUnit(XsecUnit::Pb),
                ),
                (
                    "unc_pdf_down_fb",
                    "unc_pdf_up_fb",
                    FieldUncUnit::AbsUnit(XsecUnit::Fb),
                ),
                (
                    "unc_pdf_down_nb",
                    "unc_pdf_up_nb",
                    FieldUncUnit::AbsUnit(XsecUnit::Nb),
                ),
                (
                    "unc_pdf_down_mb",
                    "unc_pdf_up_mb",
                    FieldUncUnit::AbsUnit(XsecUnit::Mb),
                ),
                ("unc_pdf_down_rel", "unc_pdf_up_rel", FieldUncUnit::Rel),
                (
                    "unc_pdf_down_pct",
                    "unc_pdf_up_pct",
                    FieldUncUnit::RelPercent,
                ),
                (
                    "unc_pdf_down_percent",
                    "unc_pdf_up_percent",
                    FieldUncUnit::RelPercent,
                ),
                ("pdf_down_rel", "pdf_up_rel", FieldUncUnit::Rel),
                (
                    "pdf_down_pb",
                    "pdf_up_pb",
                    FieldUncUnit::AbsUnit(XsecUnit::Pb),
                ),
                (
                    "pdf_down_fb",
                    "pdf_up_fb",
                    FieldUncUnit::AbsUnit(XsecUnit::Fb),
                ),
                ("unc_pdf_down", "unc_pdf_up", default_field_unit),
                ("pdf_down", "pdf_up", default_field_unit),
            ],
            &[
                ("unc_pdf_pb", FieldUncUnit::AbsUnit(XsecUnit::Pb)),
                ("unc_pdf_fb", FieldUncUnit::AbsUnit(XsecUnit::Fb)),
                ("unc_pdf_rel", FieldUncUnit::Rel),
                ("unc_pdf_pct", FieldUncUnit::RelPercent),
                ("unc_pdf_percent", FieldUncUnit::RelPercent),
                ("unc_pdf", default_field_unit),
                ("pdf", default_field_unit),
            ],
        )? {
            PairOutcome::Present(pd, pu) => {
                return Ok(DatumOutcome::Valid(ExtractedDatum {
                    xsec,
                    unit,
                    schema: UncSchema::SplitScalePdf,
                    kind: UncKind::Rel,
                    unc_values: vec![sd, su, pd, pu],
                }));
            }
            PairOutcome::InvalidPoint(reason) => return Ok(DatumOutcome::Skipped(reason)),
            PairOutcome::Absent => {}
        }
    }

    // Schema 2 & 1: Asymmetric or symmetric total uncertainty.
    match extract_rel_pair(
        map,
        xsec,
        unit,
        &[
            (
                "unc_down_pb",
                "unc_up_pb",
                FieldUncUnit::AbsUnit(XsecUnit::Pb),
            ),
            (
                "unc_down_fb",
                "unc_up_fb",
                FieldUncUnit::AbsUnit(XsecUnit::Fb),
            ),
            (
                "unc_down_nb",
                "unc_up_nb",
                FieldUncUnit::AbsUnit(XsecUnit::Nb),
            ),
            (
                "unc_down_mb",
                "unc_up_mb",
                FieldUncUnit::AbsUnit(XsecUnit::Mb),
            ),
            ("unc_down_rel", "unc_up_rel", FieldUncUnit::Rel),
            ("rel_unc_down", "rel_unc_up", FieldUncUnit::Rel),
            ("unc_down_pct", "unc_up_pct", FieldUncUnit::RelPercent),
            (
                "unc_down_percent",
                "unc_up_percent",
                FieldUncUnit::RelPercent,
            ),
            ("unc_down", "unc_up", default_field_unit),
            ("down", "up", default_field_unit),
            ("err_down", "err_up", default_field_unit),
        ],
        &[
            ("unc_pb", FieldUncUnit::AbsUnit(XsecUnit::Pb)),
            ("unc_fb", FieldUncUnit::AbsUnit(XsecUnit::Fb)),
            ("unc_nb", FieldUncUnit::AbsUnit(XsecUnit::Nb)),
            ("unc_mb", FieldUncUnit::AbsUnit(XsecUnit::Mb)),
            ("unc_abs", FieldUncUnit::AbsSameUnit),
            ("unc_rel", FieldUncUnit::Rel),
            ("rel_unc", FieldUncUnit::Rel),
            ("unc_pct", FieldUncUnit::RelPercent),
            ("unc_percent", FieldUncUnit::RelPercent),
            ("unc", default_field_unit),
            ("err", default_field_unit),
            ("std", default_field_unit),
        ],
    )? {
        PairOutcome::Present(td, tu) => {
            return Ok(DatumOutcome::Valid(ExtractedDatum {
                xsec,
                unit,
                schema: UncSchema::Total,
                kind: UncKind::Rel,
                unc_values: vec![td, tu],
            }));
        }
        PairOutcome::InvalidPoint(reason) => return Ok(DatumOutcome::Skipped(reason)),
        PairOutcome::Absent => {}
    }

    // Scale-only leaf (scale uncertainty without PDF or total uncertainty).
    if let Some((sd, su)) = scale_pair {
        return Ok(DatumOutcome::Valid(ExtractedDatum {
            xsec,
            unit,
            schema: UncSchema::ScaleOnly,
            kind: UncKind::Rel,
            unc_values: vec![sd, su],
        }));
    }

    Ok(DatumOutcome::Valid(ExtractedDatum {
        xsec,
        unit,
        schema: UncSchema::None,
        kind: UncKind::Rel,
        unc_values: Vec::new(),
    }))
}

fn extract_rel_pair(
    map: &serde_json::Map<String, serde_json::Value>,
    xsec: f64,
    xsec_unit: XsecUnit,
    asym_keys: &[(&str, &str, FieldUncUnit)],
    sym_keys: &[(&str, FieldUncUnit)],
) -> Result<PairOutcome> {
    for &(dn_k, up_k, field_unit) in asym_keys {
        if let (Some(dn_v), Some(up_v)) = (map.get(dn_k), map.get(up_k)) {
            let raw_dn = match parse_point_f64(dn_v, dn_k)? {
                ParsedFloat::Finite(v) => v.abs(),
                ParsedFloat::InvalidPoint(reason) => return Ok(PairOutcome::InvalidPoint(reason)),
            };
            let raw_up = match parse_point_f64(up_v, up_k)? {
                ParsedFloat::Finite(v) => v.abs(),
                ParsedFloat::InvalidPoint(reason) => return Ok(PairOutcome::InvalidPoint(reason)),
            };
            let dn = field_unit.to_rel(raw_dn, xsec, xsec_unit);
            let up = field_unit.to_rel(raw_up, xsec, xsec_unit);
            return Ok(PairOutcome::Present(dn, up));
        }
    }
    for &(sym_k, field_unit) in sym_keys {
        if let Some(v) = map.get(sym_k) {
            let raw_u = match parse_point_f64(v, sym_k)? {
                ParsedFloat::Finite(val) => val.abs(),
                ParsedFloat::InvalidPoint(reason) => return Ok(PairOutcome::InvalidPoint(reason)),
            };
            let u = field_unit.to_rel(raw_u, xsec, xsec_unit);
            return Ok(PairOutcome::Present(u, u));
        }
    }
    Ok(PairOutcome::Absent)
}

fn format_coords_label(coords: &[MassMeV]) -> String {
    coords
        .iter()
        .map(|m| format!("{} GeV", m.gev()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_fuenfundachtzig(
    obj: &serde_json::Map<String, serde_json::Value>,
    idx: usize,
    skipped_points: &mut usize,
    warnings: &mut Vec<String>,
) -> Result<ParsedSusyProcess> {
    let (slug, raw_ids) = extract_process_ids(obj, idx);
    let order_label = obj
        .get("order")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("NLO+NLL");
    let order = parse_order_label(order_label);
    let default_unit = parse_top_level_unit(obj)?;
    let default_unc_kind = parse_unc_kind_hint(obj);

    let data = obj
        .get("data")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| XsecError::InvalidImport {
            format: "susy-wg",
            reason: "missing 'data' object in fuenfundachtzig/xsec JSON".to_string(),
        })?;

    let mut raw_points: Vec<(Vec<MassMeV>, ExtractedDatum)> = Vec::new();
    let before_skipped = *skipped_points;
    collect_nested_points(
        data,
        &[],
        &slug,
        default_unit,
        default_unc_kind,
        &mut raw_points,
        skipped_points,
        warnings,
    )?;

    if raw_points.is_empty() {
        let skipped_here = *skipped_points - before_skipped;
        return Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: format!(
                "no valid positive grid points remained in 'data' for '{slug}' (skipped {skipped_here} invalid point(s))"
            ),
        });
    }

    let ndim = raw_points[0].0.len();
    build_parsed_process(
        slug,
        raw_ids,
        order,
        parse_parameters(obj, ndim),
        raw_points,
        "fuenfundachtzig",
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_nested_points(
    map: &serde_json::Map<String, serde_json::Value>,
    prefix: &[MassMeV],
    proc_slug: &str,
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
    out: &mut Vec<(Vec<MassMeV>, ExtractedDatum)>,
    skipped_points: &mut usize,
    warnings: &mut Vec<String>,
) -> Result<()> {
    for (k, v) in map {
        let mut coords = prefix.to_vec();
        coords.extend(parse_mass_key_list(k)?);
        match v {
            serde_json::Value::Object(sub) if !is_datum_leaf(sub) => {
                collect_nested_points(
                    sub,
                    &coords,
                    proc_slug,
                    default_unit,
                    default_unc_kind,
                    out,
                    skipped_points,
                    warnings,
                )?;
            }
            leaf => match extract_datum_from_value(leaf, default_unit, default_unc_kind)? {
                DatumOutcome::Valid(datum) => out.push((coords, datum)),
                DatumOutcome::Skipped(reason) => {
                    *skipped_points += 1;
                    warnings.push(format!(
                        "process '{proc_slug}': skipped invalid grid point ({}): {reason}",
                        format_coords_label(&coords)
                    ));
                }
            },
        }
    }
    Ok(())
}

fn parse_hepi(
    obj: &serde_json::Map<String, serde_json::Value>,
    idx: usize,
    skipped_points: &mut usize,
    warnings: &mut Vec<String>,
) -> Result<Vec<ParsedSusyProcess>> {
    let (base_slug, raw_ids) = extract_process_ids(obj, idx);
    let default_unit = parse_top_level_unit(obj)?;
    let default_unc_kind = parse_unc_kind_hint(obj);

    let data = obj
        .get("data")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| XsecError::InvalidImport {
            format: "susy-wg",
            reason: "missing 'data' object in HEPi JSON".to_string(),
        })?;

    if has_order_keyed_leaves(data) {
        let mut by_order: BTreeMap<String, Vec<(Vec<MassMeV>, ExtractedDatum)>> = BTreeMap::new();
        let before_skipped = *skipped_points;
        collect_hepi_order_points(
            data,
            &[],
            &base_slug,
            default_unit,
            default_unc_kind,
            &mut by_order,
            skipped_points,
            warnings,
        )?;
        if by_order.is_empty() {
            let skipped_here = *skipped_points - before_skipped;
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!(
                    "no valid positive order-keyed cross-section points found in HEPi JSON for '{base_slug}' (skipped {skipped_here} invalid point(s))"
                ),
            });
        }
        let multi = by_order.len() > 1;
        let mut out = Vec::with_capacity(by_order.len());
        for (ord_label, pts) in by_order {
            let ndim = pts[0].0.len();
            let slug = if multi {
                format!("{base_slug}_{}", sanitize_slug(&ord_label, "ord"))
            } else {
                base_slug.clone()
            };
            let order = parse_order_label(&ord_label);
            out.push(build_parsed_process(
                slug,
                raw_ids.clone(),
                order,
                parse_parameters(obj, ndim),
                pts,
                "hepi",
            )?);
        }
        Ok(out)
    } else {
        let order_label = obj
            .get("order")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("NLO+NLL");
        let order = parse_order_label(order_label);
        let mut raw_points: Vec<(Vec<MassMeV>, ExtractedDatum)> = Vec::new();
        let before_skipped = *skipped_points;
        collect_nested_points(
            data,
            &[],
            &base_slug,
            default_unit,
            default_unc_kind,
            &mut raw_points,
            skipped_points,
            warnings,
        )?;
        if raw_points.is_empty() {
            let skipped_here = *skipped_points - before_skipped;
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!(
                    "no valid positive grid points remained in HEPi 'data' for '{base_slug}' (skipped {skipped_here} invalid point(s))"
                ),
            });
        }
        let ndim = raw_points[0].0.len();
        Ok(vec![build_parsed_process(
            base_slug,
            raw_ids,
            order,
            parse_parameters(obj, ndim),
            raw_points,
            "hepi",
        )?])
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_hepi_order_points(
    map: &serde_json::Map<String, serde_json::Value>,
    prefix: &[MassMeV],
    proc_slug: &str,
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
    by_order: &mut BTreeMap<String, Vec<(Vec<MassMeV>, ExtractedDatum)>>,
    skipped_points: &mut usize,
    warnings: &mut Vec<String>,
) -> Result<()> {
    // Check if THIS object's keys are perturbative order labels (e.g. "LO", "NLO+NLL").
    if !map.is_empty() && map.keys().all(|k| is_order_key(k)) {
        if prefix.is_empty() {
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: "found order-keyed entry without enclosing mass coordinate".to_string(),
            });
        }
        for (ord_key, leaf) in map {
            match extract_datum_from_value(leaf, default_unit, default_unc_kind)? {
                DatumOutcome::Valid(datum) => {
                    by_order
                        .entry(ord_key.clone())
                        .or_default()
                        .push((prefix.to_vec(), datum));
                }
                DatumOutcome::Skipped(reason) => {
                    *skipped_points += 1;
                    warnings.push(format!(
                        "process '{proc_slug}' ({ord_key}): skipped invalid grid point ({}): {reason}",
                        format_coords_label(prefix)
                    ));
                }
            }
        }
        return Ok(());
    }

    for (k, v) in map {
        let mut coords = prefix.to_vec();
        coords.extend(parse_mass_key_list(k)?);
        if v.is_null() {
            *skipped_points += 1;
            warnings.push(format!(
                "process '{proc_slug}': skipped null entry at ({})",
                format_coords_label(&coords)
            ));
            continue;
        }
        let sub = v.as_object().ok_or_else(|| XsecError::InvalidImport {
            format: "susy-wg",
            reason: format!("expected nested object under mass key '{k}' in HEPi JSON"),
        })?;
        collect_hepi_order_points(
            sub,
            &coords,
            proc_slug,
            default_unit,
            default_unc_kind,
            by_order,
            skipped_points,
            warnings,
        )?;
    }
    Ok(())
}

fn build_parsed_process(
    slug: String,
    raw_ids: Vec<String>,
    order: Order,
    declared_axes: Vec<ParsedAxis>,
    mut raw_points: Vec<(Vec<MassMeV>, ExtractedDatum)>,
    source_format: &'static str,
) -> Result<ParsedSusyProcess> {
    let ndim = raw_points[0].0.len();
    if ndim == 0 || ndim > 6 {
        return Err(XsecError::InvalidImport {
            format: "susy-wg",
            reason: format!("unsupported grid dimensionality {ndim} (expected 1..=6)"),
        });
    }
    for (coords, _) in &raw_points {
        if coords.len() != ndim {
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!(
                    "inconsistent coordinate dimensionality in grid: expected {ndim}, got {}",
                    coords.len()
                ),
            });
        }
    }

    // Infer axes when "parameters" metadata is absent (handles the 4 fuenfundachtzig files missing "parameters").
    let axes: Vec<ParsedAxis> = if declared_axes.len() == ndim {
        declared_axes
    } else {
        (0..ndim)
            .map(|d| ParsedAxis {
                name: format!("m{}", d + 1),
                unit: Some("GeV".to_string()),
            })
            .collect()
    };

    // Sort points strictly by quantized MassMeV coordinates and reject duplicates.
    raw_points.sort_by(|a, b| a.0.cmp(&b.0));
    for pair in raw_points.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!("duplicate grid coordinate {:?}", pair[0].0),
            });
        }
    }

    let unit = raw_points[0].1.unit;
    let unc_schema = raw_points[0].1.schema;
    let unc_kind = raw_points[0].1.kind;

    let mut points = Vec::with_capacity(raw_points.len());
    for (coords_mev, d) in raw_points {
        if d.unit != unit {
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: format!(
                    "mixed cross-section units within one grid ({} vs {})",
                    unit, d.unit
                ),
            });
        }
        if d.schema != unc_schema || d.kind != unc_kind {
            return Err(XsecError::InvalidImport {
                format: "susy-wg",
                reason: "inconsistent uncertainty schema across points in one grid".to_string(),
            });
        }
        points.push(ParsedPoint {
            coords_mev,
            xsec: d.xsec,
            unc_values: d.unc_values,
        });
    }

    Ok(ParsedSusyProcess {
        slug,
        raw_ids,
        order,
        unit,
        axes,
        unc_schema,
        unc_kind,
        points,
        source_format,
    })
}

fn emit_susy_pack(
    pack_id: &str,
    edition: &str,
    sqrt_s_tev: f64,
    processes: &[ParsedSusyProcess],
    meta: &ImportMeta,
    skipped_points: usize,
    warnings: Vec<String>,
) -> Result<SusyPackOutput> {
    let mut out = String::new();
    let mut tables = BTreeMap::new();

    let _ = writeln!(&mut out, "schema = \"xsec-pack/0\"");
    let _ = writeln!(&mut out, "id = {}", toml_quote(pack_id));
    let _ = writeln!(&mut out, "edition = {}", toml_quote(edition));
    let _ = writeln!(&mut out, "license = {}", toml_quote(&meta.license));
    out.push('\n');
    let _ = writeln!(&mut out, "[[source]]");
    let _ = writeln!(&mut out, "key = \"LHCSUSYWG\"");
    let _ = writeln!(&mut out, "kind = \"database\"");
    let _ = writeln!(&mut out, "license = {}", toml_quote(&meta.license));
    let _ = writeln!(
        &mut out,
        "see_also = \"https://twiki.cern.ch/twiki/bin/view/LHCPhysics/SUSYCrossSections\""
    );

    let mut seen_slugs: BTreeSet<String> = BTreeSet::new();

    for proc in processes {
        validate_slug(&proc.slug)?;
        if !seen_slugs.insert(proc.slug.clone()) {
            return Err(XsecError::AmbiguousMatch {
                target: proc.slug.clone(),
                candidates: vec![proc.slug.clone()],
            });
        }

        let ndim = proc.axes.len();
        let mut axis_scales = Vec::with_capacity(ndim);
        let mut axis_unique: Vec<BTreeSet<MassMeV>> = vec![BTreeSet::new(); ndim];
        for pt in &proc.points {
            for (d, &m) in pt.coords_mev.iter().enumerate() {
                axis_unique[d].insert(m);
            }
        }
        for uniq in &axis_unique {
            let all_pos = uniq.iter().all(|m| m.mev() > 0);
            axis_scales.push(if all_pos {
                AxisScale::Log
            } else {
                AxisScale::Linear
            });
        }

        let interp_str = if ndim == 1 {
            if proc.points.len() >= 4 {
                "pchip"
            } else {
                "linear"
            }
        } else {
            let expected_tensor: usize = axis_unique
                .iter()
                .try_fold(1usize, |acc, s| acc.checked_mul(s.len()))
                .unwrap_or(usize::MAX);
            let is_complete_tensor =
                proc.points.len() == expected_tensor && axis_unique.iter().all(|s| s.len() >= 2);
            if is_complete_tensor {
                "linear"
            } else {
                "none"
            }
        };

        let mut columns: Vec<String> = proc.axes.iter().map(|a| a.name.clone()).collect();
        columns.push("xsec".to_string());
        match proc.unc_schema {
            UncSchema::None => {}
            UncSchema::Total => {
                columns.push("total_down".to_string());
                columns.push("total_up".to_string());
            }
            UncSchema::ScaleOnly => {
                columns.push("scale_down".to_string());
                columns.push("scale_up".to_string());
            }
            UncSchema::SplitScalePdf => {
                columns.push("scale_down".to_string());
                columns.push("scale_up".to_string());
                columns.push("pdf_down".to_string());
                columns.push("pdf_up".to_string());
            }
            UncSchema::SplitScalePdfAlphas => {
                columns.push("scale_down".to_string());
                columns.push("scale_up".to_string());
                columns.push("pdf_alphas_down".to_string());
                columns.push("pdf_alphas_up".to_string());
            }
        }

        out.push('\n');
        let _ = writeln!(&mut out, "[[process]]");
        let _ = writeln!(&mut out, "id = {}", toml_quote(&proc.slug));
        let _ = writeln!(&mut out, "sqrt_s_tev = {}", format_toml_f64(sqrt_s_tev));
        let _ = writeln!(&mut out, "cc = \"self\"");
        let _ = writeln!(
            &mut out,
            "order = {}",
            format_order_inline_toml(&proc.order)
        );
        let _ = writeln!(&mut out, "ew = \"none\"");
        let _ = writeln!(&mut out, "includes = []");
        let _ = writeln!(&mut out, "source = \"LHCSUSYWG\"");
        let _ = writeln!(&mut out, "unit = {}", toml_quote(proc.unit.as_str()));

        let axes_toml: Vec<String> = proc
            .axes
            .iter()
            .zip(axis_scales.iter())
            .map(|(a, &sc)| {
                let scale_str = match sc {
                    AxisScale::Log => "log",
                    AxisScale::Linear => "linear",
                };
                match &a.unit {
                    Some(u) => format!(
                        "{{ name = {}, unit = {}, scale = \"{scale_str}\" }}",
                        toml_quote(&a.name),
                        toml_quote(u)
                    ),
                    None => format!(
                        "{{ name = {}, scale = \"{scale_str}\" }}",
                        toml_quote(&a.name)
                    ),
                }
            })
            .collect();
        let _ = writeln!(&mut out, "axes = [{}]", axes_toml.join(", "));
        let _ = writeln!(&mut out, "interp = \"{interp_str}\"");

        if proc.unc_schema != UncSchema::None {
            let kind_str = match proc.unc_kind {
                UncKind::Rel => "rel",
                UncKind::RelPercent => "rel_percent",
                UncKind::Abs => "abs",
            };
            let rule_str = match proc.unc_schema {
                UncSchema::Total => "given",
                UncSchema::ScaleOnly
                | UncSchema::SplitScalePdf
                | UncSchema::SplitScalePdfAlphas => "quadrature",
                UncSchema::None => unreachable!(),
            };
            let _ = writeln!(
                &mut out,
                "unc = {{ kind = \"{kind_str}\", total_rule = \"{rule_str}\" }}"
            );
        }

        let _ = writeln!(
            &mut out,
            "x-susy-format = {}",
            toml_quote(proc.source_format)
        );
        if !proc.raw_ids.is_empty() {
            let ids_toml: Vec<String> = proc.raw_ids.iter().map(|s| toml_quote(s)).collect();
            let _ = writeln!(&mut out, "x-process-ids = [{}]", ids_toml.join(", "));
        }

        if proc.points.len() > INLINE_POINT_LIMIT {
            let table_path = format!("tables/{}.csv", proc.slug);
            let mut csv = String::new();
            csv.push_str(&columns.join(","));
            csv.push('\n');
            for pt in &proc.points {
                let mut cells: Vec<String> = pt
                    .coords_mev
                    .iter()
                    .map(|m| format_toml_f64(m.gev()))
                    .collect();
                cells.push(format_toml_f64(pt.xsec));
                for &u in &pt.unc_values {
                    cells.push(format_toml_f64(u));
                }
                csv.push_str(&cells.join(","));
                csv.push('\n');
            }
            let _ = writeln!(&mut out, "table = {}", toml_quote(&table_path));
            tables.insert(table_path, csv);
        } else {
            let cols_toml: Vec<String> = columns.iter().map(|c| toml_quote(c)).collect();
            let _ = writeln!(&mut out, "columns = [{}]", cols_toml.join(", "));
            let _ = writeln!(&mut out, "points = [");
            for pt in &proc.points {
                let mut cells: Vec<String> = pt
                    .coords_mev
                    .iter()
                    .map(|m| format_toml_f64(m.gev()))
                    .collect();
                cells.push(format_toml_f64(pt.xsec));
                for &u in &pt.unc_values {
                    cells.push(format_toml_f64(u));
                }
                let _ = writeln!(&mut out, "  [{}],", cells.join(", "));
            }
            let _ = writeln!(&mut out, "]");
        }

        let primary_id = proc
            .raw_ids
            .first()
            .map(String::as_str)
            .unwrap_or(&proc.slug);
        let location = format!("format={}, process={primary_id}", proc.source_format);
        let transform = (proc.unc_schema != UncSchema::None)
            .then_some("uncertainties normalized to positive relative fractions");
        write_imported_origin_toml(&mut out, meta, &location, "susy-wg", transform);
    }

    Ok(SusyPackOutput {
        pack_toml: out,
        tables,
        process_count: processes.len(),
        skipped_points,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::PackRegistry;
    use crate::pack::Pack;
    use crate::process::{InterpMethod, ProcessGrid};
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
