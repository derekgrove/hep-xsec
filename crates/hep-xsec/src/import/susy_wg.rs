use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::import::{
    format_order_inline_toml, format_toml_f64, parse_order_label, sanitize_slug, toml_quote,
};
use crate::process::{validate_slug, AxisScale, MassMeV, Order, SqrtSGeV};
use crate::unc::UncKind;
use crate::units::XsecUnit;

/// Maximum number of grid rows emitted inline in `pack.toml`; larger grids emit relative CSV tables.
const INLINE_POINT_LIMIT: usize = 16;

/// Supported offline SUSY cross-section working group JSON formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SusyWgFormat {
    Auto,
    Fuenfundachtzig,
    Hepi,
}

/// Generated `xsec-pack/0` TOML plus any companion relative comment-free CSV tables.
#[derive(Debug, Clone, PartialEq)]
pub struct SusyPackOutput {
    pub pack_toml: String,
    pub tables: BTreeMap<String, String>,
    pub process_count: usize,
}

/// Import an offline LHC SUSY-WG JSON file (`fuenfundachtzig/xsec` or `APN-Pucky/HEPi` format)
/// into a valid `xsec-pack/0` TOML document and companion relative CSV tables (for grids with
/// `> 16` points), with zero filesystem or network I/O.
pub fn import_susy_wg_json(
    input: &str,
    pack_id: &str,
    edition: &str,
    sqrt_s_tev: f64,
    format: SusyWgFormat,
) -> Result<SusyPackOutput> {
    validate_slug(pack_id)?;
    SqrtSGeV::from_tev(sqrt_s_tev)?;
    if edition.trim().is_empty() {
        return Err(XsecError::InvalidImport {
            format: "susy_wg",
            reason: "edition cannot be empty".to_string(),
        });
    }

    let root: serde_json::Value = serde_json::from_str(input)?;
    let root_objs: Vec<&serde_json::Map<String, serde_json::Value>> = match &root {
        serde_json::Value::Object(map) => vec![map],
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                return Err(XsecError::InvalidImport {
                    format: "susy_wg",
                    reason: "input JSON array is empty".to_string(),
                });
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item.as_object().ok_or_else(|| XsecError::InvalidImport {
                    format: "susy_wg",
                    reason: "expected JSON objects in top-level array".to_string(),
                })?;
                out.push(obj);
            }
            out
        }
        _ => {
            return Err(XsecError::InvalidImport {
                format: "susy_wg",
                reason: "expected top-level JSON object or array of objects".to_string(),
            });
        }
    };

    let mut processes: Vec<ParsedSusyProcess> = Vec::new();
    for (idx, obj) in root_objs.iter().enumerate() {
        let detected = match format {
            SusyWgFormat::Auto => detect_format(obj)?,
            other => other,
        };
        match detected {
            SusyWgFormat::Fuenfundachtzig => {
                processes.push(parse_fuenfundachtzig(obj, idx)?);
            }
            SusyWgFormat::Hepi => {
                processes.extend(parse_hepi(obj, idx)?);
            }
            SusyWgFormat::Auto => unreachable!(),
        }
    }

    if processes.is_empty() {
        return Err(XsecError::InvalidImport {
            format: "susy_wg",
            reason: "no SUSY cross-section processes extracted from JSON".to_string(),
        });
    }

    emit_susy_pack(pack_id, edition, sqrt_s_tev, &processes)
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
            format: "susy_wg",
            reason: "missing 'data' object in SUSY-WG JSON".to_string(),
        })?;
    if data.is_empty() {
        return Err(XsecError::InvalidImport {
            format: "susy_wg",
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

fn parse_parameters(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<ParsedAxis> {
    let Some(serde_json::Value::Array(arr)) = obj.get("parameters") else {
        return Vec::new();
    };
    let mut axes = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        match item {
            serde_json::Value::String(name) if !name.trim().is_empty() => {
                axes.push(ParsedAxis {
                    name: sanitize_slug(name.trim(), &format!("m{}", idx + 1)),
                    unit: Some("GeV".to_string()),
                });
            }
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
                axes.push(ParsedAxis { name, unit });
            }
            _ => {}
        }
    }
    axes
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

fn parse_json_f64(val: &serde_json::Value, field: &str) -> Result<f64> {
    let v = match val {
        serde_json::Value::Number(n) => n.as_f64().ok_or_else(|| XsecError::InvalidImport {
            format: "susy_wg",
            reason: format!("non-representable number in '{field}'"),
        })?,
        serde_json::Value::String(s) => {
            s.trim()
                .parse::<f64>()
                .map_err(|_| XsecError::InvalidImport {
                    format: "susy_wg",
                    reason: format!("cannot parse '{s}' as float in '{field}'"),
                })?
        }
        other => {
            return Err(XsecError::InvalidImport {
                format: "susy_wg",
                reason: format!("expected numeric value for '{field}', got {other}"),
            });
        }
    };
    if !v.is_finite() {
        return Err(XsecError::InvalidImport {
            format: "susy_wg",
            reason: format!("non-finite float in '{field}'"),
        });
    }
    Ok(v)
}

fn parse_unit_str(s: Option<&str>) -> XsecUnit {
    match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("fb") => XsecUnit::Fb,
        Some("nb") => XsecUnit::Nb,
        Some("mb") => XsecUnit::Mb,
        _ => XsecUnit::Pb,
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

struct ExtractedDatum {
    xsec: f64,
    unit: XsecUnit,
    schema: UncSchema,
    kind: UncKind,
    unc_values: Vec<f64>,
}

fn extract_datum_from_value(
    val: &serde_json::Value,
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
) -> Result<ExtractedDatum> {
    match val {
        serde_json::Value::Number(_) | serde_json::Value::String(_) => {
            let xsec = parse_json_f64(val, "xsec")?;
            if xsec <= 0.0 {
                return Err(XsecError::InvalidImport {
                    format: "susy_wg",
                    reason: format!("SUSY cross section must be > 0 (got {xsec})"),
                });
            }
            Ok(ExtractedDatum {
                xsec,
                unit: default_unit,
                schema: UncSchema::None,
                kind: default_unc_kind.unwrap_or(UncKind::Abs),
                unc_values: Vec::new(),
            })
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() || arr.len() > 3 {
                return Err(XsecError::InvalidImport {
                    format: "susy_wg",
                    reason: format!(
                        "expected [xsec], [xsec, unc], or [xsec, down, up], got len {}",
                        arr.len()
                    ),
                });
            }
            let xsec = parse_json_f64(&arr[0], "xsec")?;
            if xsec <= 0.0 {
                return Err(XsecError::InvalidImport {
                    format: "susy_wg",
                    reason: format!("SUSY cross section must be > 0 (got {xsec})"),
                });
            }
            match arr.len() {
                1 => Ok(ExtractedDatum {
                    xsec,
                    unit: default_unit,
                    schema: UncSchema::None,
                    kind: default_unc_kind.unwrap_or(UncKind::Abs),
                    unc_values: Vec::new(),
                }),
                2 => {
                    let u = parse_json_f64(&arr[1], "unc")?.abs();
                    Ok(ExtractedDatum {
                        xsec,
                        unit: default_unit,
                        schema: UncSchema::Total,
                        kind: default_unc_kind.unwrap_or(UncKind::Abs),
                        unc_values: vec![u, u],
                    })
                }
                3 => {
                    let dn = parse_json_f64(&arr[1], "unc_down")?.abs();
                    let up = parse_json_f64(&arr[2], "unc_up")?.abs();
                    Ok(ExtractedDatum {
                        xsec,
                        unit: default_unit,
                        schema: UncSchema::Total,
                        kind: default_unc_kind.unwrap_or(UncKind::Abs),
                        unc_values: vec![dn, up],
                    })
                }
                _ => unreachable!(),
            }
        }
        serde_json::Value::Object(map) => {
            extract_datum_from_object(map, default_unit, default_unc_kind)
        }
        other => Err(XsecError::InvalidImport {
            format: "susy_wg",
            reason: format!("unexpected datum JSON type: {other}"),
        }),
    }
}

fn extract_datum_from_object(
    map: &serde_json::Map<String, serde_json::Value>,
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
) -> Result<ExtractedDatum> {
    let (xsec, unit) = if let Some(v) = map.get("xsec_pb") {
        (parse_json_f64(v, "xsec_pb")?, XsecUnit::Pb)
    } else if let Some(v) = map.get("xsec_fb") {
        (parse_json_f64(v, "xsec_fb")?, XsecUnit::Fb)
    } else if let Some(v) = map
        .get("xsec")
        .or_else(|| map.get("value"))
        .or_else(|| map.get("central"))
        .or_else(|| map.get("mean"))
    {
        (parse_json_f64(v, "xsec")?, default_unit)
    } else {
        return Err(XsecError::InvalidImport {
            format: "susy_wg",
            reason: "datum object missing xsec_pb / xsec_fb / xsec / value".to_string(),
        });
    };

    if xsec <= 0.0 {
        return Err(XsecError::InvalidImport {
            format: "susy_wg",
            reason: format!("SUSY cross section must be > 0 (got {xsec})"),
        });
    }

    // Schema 3: Split scale + PDF (or scale + pdf_alphas).
    if let Some((sd, su, kind_scale)) = extract_pair(
        map,
        &[
            ("unc_scale_down_pb", "unc_scale_up_pb", UncKind::Abs),
            ("unc_scale_down_fb", "unc_scale_up_fb", UncKind::Abs),
            ("unc_scale_down_rel", "unc_scale_up_rel", UncKind::Rel),
            ("scale_down_rel", "scale_up_rel", UncKind::Rel),
            ("scale_down_pb", "scale_up_pb", UncKind::Abs),
            (
                "unc_scale_down",
                "unc_scale_up",
                default_unc_kind.unwrap_or(UncKind::Abs),
            ),
            (
                "scale_down",
                "scale_up",
                default_unc_kind.unwrap_or(UncKind::Abs),
            ),
        ],
        &[
            ("unc_scale_pb", UncKind::Abs),
            ("unc_scale_rel", UncKind::Rel),
            ("unc_scale", default_unc_kind.unwrap_or(UncKind::Abs)),
            ("scale", default_unc_kind.unwrap_or(UncKind::Abs)),
        ],
    )? {
        if let Some((pd, pu, _)) = extract_pair(
            map,
            &[
                ("unc_pdfas_down_pb", "unc_pdfas_up_pb", UncKind::Abs),
                (
                    "unc_pdf_alphas_down_pb",
                    "unc_pdf_alphas_up_pb",
                    UncKind::Abs,
                ),
                ("unc_pdfas_down_rel", "unc_pdfas_up_rel", UncKind::Rel),
                ("pdf_alphas_down", "pdf_alphas_up", kind_scale),
            ],
            &[
                ("unc_pdfas_pb", UncKind::Abs),
                ("unc_pdf_alphas_pb", UncKind::Abs),
                ("unc_pdfas", kind_scale),
            ],
        )? {
            return Ok(ExtractedDatum {
                xsec,
                unit,
                schema: UncSchema::SplitScalePdfAlphas,
                kind: kind_scale,
                unc_values: vec![sd, su, pd, pu],
            });
        }
        if let Some((pd, pu, _)) = extract_pair(
            map,
            &[
                ("unc_pdf_down_pb", "unc_pdf_up_pb", UncKind::Abs),
                ("unc_pdf_down_fb", "unc_pdf_up_fb", UncKind::Abs),
                ("unc_pdf_down_rel", "unc_pdf_up_rel", UncKind::Rel),
                ("pdf_down_rel", "pdf_up_rel", UncKind::Rel),
                ("pdf_down_pb", "pdf_up_pb", UncKind::Abs),
                ("unc_pdf_down", "unc_pdf_up", kind_scale),
                ("pdf_down", "pdf_up", kind_scale),
            ],
            &[
                ("unc_pdf_pb", UncKind::Abs),
                ("unc_pdf_rel", UncKind::Rel),
                ("unc_pdf", kind_scale),
                ("pdf", kind_scale),
            ],
        )? {
            return Ok(ExtractedDatum {
                xsec,
                unit,
                schema: UncSchema::SplitScalePdf,
                kind: kind_scale,
                unc_values: vec![sd, su, pd, pu],
            });
        }
    }

    // Schema 2 & 1: Asymmetric or symmetric total uncertainty.
    if let Some((td, tu, kind)) = extract_pair(
        map,
        &[
            ("unc_down_pb", "unc_up_pb", UncKind::Abs),
            ("unc_down_fb", "unc_up_fb", UncKind::Abs),
            ("unc_down_rel", "unc_up_rel", UncKind::Rel),
            ("rel_unc_down", "rel_unc_up", UncKind::Rel),
            ("unc_down_pct", "unc_up_pct", UncKind::RelPercent),
            ("unc_down_percent", "unc_up_percent", UncKind::RelPercent),
            (
                "unc_down",
                "unc_up",
                default_unc_kind.unwrap_or(UncKind::Abs),
            ),
            ("down", "up", default_unc_kind.unwrap_or(UncKind::Abs)),
            (
                "err_down",
                "err_up",
                default_unc_kind.unwrap_or(UncKind::Abs),
            ),
        ],
        &[
            ("unc_pb", UncKind::Abs),
            ("unc_fb", UncKind::Abs),
            ("unc_abs", UncKind::Abs),
            ("unc_rel", UncKind::Rel),
            ("rel_unc", UncKind::Rel),
            ("unc_pct", UncKind::RelPercent),
            ("unc_percent", UncKind::RelPercent),
            ("unc", default_unc_kind.unwrap_or(UncKind::Abs)),
            ("err", default_unc_kind.unwrap_or(UncKind::Abs)),
            ("std", default_unc_kind.unwrap_or(UncKind::Abs)),
        ],
    )? {
        return Ok(ExtractedDatum {
            xsec,
            unit,
            schema: UncSchema::Total,
            kind,
            unc_values: vec![td, tu],
        });
    }

    Ok(ExtractedDatum {
        xsec,
        unit,
        schema: UncSchema::None,
        kind: default_unc_kind.unwrap_or(UncKind::Abs),
        unc_values: Vec::new(),
    })
}

fn extract_pair(
    map: &serde_json::Map<String, serde_json::Value>,
    asym_keys: &[(&str, &str, UncKind)],
    sym_keys: &[(&str, UncKind)],
) -> Result<Option<(f64, f64, UncKind)>> {
    for &(dn_k, up_k, kind) in asym_keys {
        if let (Some(dn_v), Some(up_v)) = (map.get(dn_k), map.get(up_k)) {
            let dn = parse_json_f64(dn_v, dn_k)?.abs();
            let up = parse_json_f64(up_v, up_k)?.abs();
            return Ok(Some((dn, up, kind)));
        }
    }
    for &(sym_k, kind) in sym_keys {
        if let Some(v) = map.get(sym_k) {
            let u = parse_json_f64(v, sym_k)?.abs();
            return Ok(Some((u, u, kind)));
        }
    }
    Ok(None)
}

fn parse_fuenfundachtzig(
    obj: &serde_json::Map<String, serde_json::Value>,
    idx: usize,
) -> Result<ParsedSusyProcess> {
    let (slug, raw_ids) = extract_process_ids(obj, idx);
    let order_label = obj
        .get("order")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("NLO+NLL");
    let order = parse_order_label(order_label);
    let default_unit = parse_unit_str(obj.get("unit").and_then(serde_json::Value::as_str));
    let default_unc_kind = parse_unc_kind_hint(obj);

    let data = obj
        .get("data")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| XsecError::InvalidImport {
            format: "susy_wg",
            reason: "missing 'data' object in fuenfundachtzig/xsec JSON".to_string(),
        })?;

    let mut raw_points: Vec<(Vec<MassMeV>, ExtractedDatum)> = Vec::new();
    collect_nested_points(data, &[], default_unit, default_unc_kind, &mut raw_points)?;

    if raw_points.is_empty() {
        return Err(XsecError::InvalidImport {
            format: "susy_wg",
            reason: "no grid points found in 'data'".to_string(),
        });
    }

    build_parsed_process(
        slug,
        raw_ids,
        order,
        parse_parameters(obj),
        raw_points,
        "fuenfundachtzig",
    )
}

fn collect_nested_points(
    map: &serde_json::Map<String, serde_json::Value>,
    prefix: &[MassMeV],
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
    out: &mut Vec<(Vec<MassMeV>, ExtractedDatum)>,
) -> Result<()> {
    for (k, v) in map {
        let mut coords = prefix.to_vec();
        coords.extend(parse_mass_key_list(k)?);
        match v {
            serde_json::Value::Object(sub) if !is_datum_leaf(sub) => {
                collect_nested_points(sub, &coords, default_unit, default_unc_kind, out)?;
            }
            leaf => {
                let datum = extract_datum_from_value(leaf, default_unit, default_unc_kind)?;
                out.push((coords, datum));
            }
        }
    }
    Ok(())
}

fn parse_hepi(
    obj: &serde_json::Map<String, serde_json::Value>,
    idx: usize,
) -> Result<Vec<ParsedSusyProcess>> {
    let (base_slug, raw_ids) = extract_process_ids(obj, idx);
    let default_unit = parse_unit_str(obj.get("unit").and_then(serde_json::Value::as_str));
    let default_unc_kind = parse_unc_kind_hint(obj);
    let declared_axes = parse_parameters(obj);

    let data = obj
        .get("data")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| XsecError::InvalidImport {
            format: "susy_wg",
            reason: "missing 'data' object in HEPi JSON".to_string(),
        })?;

    if has_order_keyed_leaves(data) {
        let mut by_order: BTreeMap<String, Vec<(Vec<MassMeV>, ExtractedDatum)>> = BTreeMap::new();
        collect_hepi_order_points(data, &[], default_unit, default_unc_kind, &mut by_order)?;
        if by_order.is_empty() {
            return Err(XsecError::InvalidImport {
                format: "susy_wg",
                reason: "no order-keyed cross-section points found in HEPi JSON".to_string(),
            });
        }
        let multi = by_order.len() > 1;
        let mut out = Vec::with_capacity(by_order.len());
        for (ord_label, pts) in by_order {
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
                declared_axes.clone(),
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
        collect_nested_points(data, &[], default_unit, default_unc_kind, &mut raw_points)?;
        if raw_points.is_empty() {
            return Err(XsecError::InvalidImport {
                format: "susy_wg",
                reason: "no grid points found in HEPi 'data'".to_string(),
            });
        }
        Ok(vec![build_parsed_process(
            base_slug,
            raw_ids,
            order,
            declared_axes,
            raw_points,
            "hepi",
        )?])
    }
}

fn collect_hepi_order_points(
    map: &serde_json::Map<String, serde_json::Value>,
    prefix: &[MassMeV],
    default_unit: XsecUnit,
    default_unc_kind: Option<UncKind>,
    by_order: &mut BTreeMap<String, Vec<(Vec<MassMeV>, ExtractedDatum)>>,
) -> Result<()> {
    // Check if THIS object's keys are perturbative order labels (e.g. "LO", "NLO+NLL").
    if !map.is_empty() && map.keys().all(|k| is_order_key(k)) {
        if prefix.is_empty() {
            return Err(XsecError::InvalidImport {
                format: "susy_wg",
                reason: "found order-keyed entry without enclosing mass coordinate".to_string(),
            });
        }
        for (ord_key, leaf) in map {
            let datum = extract_datum_from_value(leaf, default_unit, default_unc_kind)?;
            by_order
                .entry(ord_key.clone())
                .or_default()
                .push((prefix.to_vec(), datum));
        }
        return Ok(());
    }

    for (k, v) in map {
        let mut coords = prefix.to_vec();
        coords.extend(parse_mass_key_list(k)?);
        let sub = v.as_object().ok_or_else(|| XsecError::InvalidImport {
            format: "susy_wg",
            reason: format!("expected nested object under mass key '{k}' in HEPi JSON"),
        })?;
        collect_hepi_order_points(sub, &coords, default_unit, default_unc_kind, by_order)?;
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
            format: "susy_wg",
            reason: format!("unsupported grid dimensionality {ndim} (expected 1..=6)"),
        });
    }
    for (coords, _) in &raw_points {
        if coords.len() != ndim {
            return Err(XsecError::InvalidImport {
                format: "susy_wg",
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
                format: "susy_wg",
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
                format: "susy_wg",
                reason: format!(
                    "mixed cross-section units within one grid ({} vs {})",
                    unit, d.unit
                ),
            });
        }
        if d.schema != unc_schema || d.kind != unc_kind {
            return Err(XsecError::InvalidImport {
                format: "susy_wg",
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
) -> Result<SusyPackOutput> {
    let mut out = String::new();
    let mut tables = BTreeMap::new();

    let _ = writeln!(&mut out, "schema = \"xsec-pack/0\"");
    let _ = writeln!(&mut out, "id = {}", toml_quote(pack_id));
    let _ = writeln!(&mut out, "edition = {}", toml_quote(edition));
    let _ = writeln!(&mut out, "license = \"CC-BY-4.0\"");
    out.push('\n');
    let _ = writeln!(&mut out, "[[source]]");
    let _ = writeln!(&mut out, "key = \"LHCSUSYWG\"");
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
                UncSchema::SplitScalePdf | UncSchema::SplitScalePdfAlphas => "quadrature",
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
    }

    Ok(SusyPackOutput {
        pack_toml: out,
        tables,
        process_count: processes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::PackRegistry;
    use crate::pack::Pack;
    use crate::process::{InterpMethod, ProcessGrid};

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
        assert_eq!(pack.processes.len(), 1);
        let proc = &pack.processes[0];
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
}
