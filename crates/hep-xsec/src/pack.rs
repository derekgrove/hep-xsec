use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::interp::{DiscreteGrid, Grid1D, RectilinearGrid};
use crate::process::{
    validate_slug, AxisSpec, BranchingRatio, BranchingRatioGrid, ChargeConjugate, EwTreatment,
    GridDatum, IncludeTag, Inputs, InterpMethod, Order, Process, ProcessGrid, ProcessId,
    SourceEntry, SqrtSGeV,
};
use crate::provenance::EntryOrigin;
use crate::unc::{TheoryUnc, TotalRule, UncComponent, UncKind};
use crate::units::{CrossSection, XsecUnit};

/// Recognized uncertainty component stems in grid tables (in addition to any key listed in `unc.correlations`).
const KNOWN_GRID_UNC_COMPONENTS: &[&str] = &[
    "scale",
    "pdf",
    "alphas",
    "pdf_alphas",
    "m_top",
    "ew",
    "mc_stat",
    "thu",
    "pu_mq",
    "pu_alphas",
    "twoloop_approx",
    "total",
];

/// Scope of an edition supersession attached to a [`Pack`] strictly outside its content SHA-256.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SupersessionScope {
    /// Supersedes both production cross sections and branching ratios.
    #[default]
    All,
    /// Supersedes production cross sections (`[[process]]`) only; branching ratios remain authoritative.
    ProcessesOnly,
    /// Supersedes branching ratios (`[[br]]`) only; production cross sections remain authoritative.
    BranchingRatiosOnly,
    /// Explicit scoped supersession restricting to specific slugs and/or center-of-mass energies.
    Scoped {
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        process_slugs: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        br_slugs: BTreeSet<String>,
        /// Optional set of center-of-mass energies in GeV (`13000`, `13600`, ...). Empty means all energies.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        sqrt_s_gev: BTreeSet<u32>,
    },
}

impl SupersessionScope {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::ProcessesOnly => "processes_only",
            Self::BranchingRatiosOnly => "branching_ratios_only",
            Self::Scoped { .. } => "scoped",
        }
    }
}

impl SupersessionScope {
    /// Whether this scope marks the given process slug at `sqrt_s` as superseded.
    pub fn supersedes_process(&self, slug: &str, sqrt_s: SqrtSGeV) -> bool {
        match self {
            Self::All | Self::ProcessesOnly => true,
            Self::BranchingRatiosOnly => false,
            Self::Scoped {
                process_slugs,
                sqrt_s_gev,
                ..
            } => {
                let slug_match = !process_slugs.is_empty() && process_slugs.contains(slug);
                let energy_match = sqrt_s_gev.is_empty() || sqrt_s_gev.contains(&sqrt_s.gev());
                slug_match && energy_match
            }
        }
    }

    /// Whether this scope marks the given branching-ratio slug as superseded.
    pub fn supersedes_br(&self, slug: &str) -> bool {
        match self {
            Self::All | Self::BranchingRatiosOnly => true,
            Self::ProcessesOnly => false,
            Self::Scoped { br_slugs, .. } => !br_slugs.is_empty() && br_slugs.contains(slug),
        }
    }
}

/// Loaded, strictly validated `xsec-pack/0` bundle.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct Pack {
    pub schema: String,
    pub id: String,
    pub edition: String,
    pub license: String,
    pub superseded_by: Option<String>,
    /// Structured supersession scope (strictly outside `content_sha256`).
    pub supersession_scope: SupersessionScope,
    /// Deterministic SHA-256 hex digest over the pack text + NUL + sorted referenced CSV tables.
    pub content_sha256: String,
    pub sources: BTreeMap<String, SourceEntry>,
    pub processes: Vec<Process>,
    pub branching_ratios: Vec<BranchingRatio>,
    pub extensions: BTreeMap<String, serde_json::Value>,
}

impl Pack {
    /// Parse a pack from TOML text with optional relative CSV table lookup (zero filesystem access in core).
    pub fn from_toml_str<'a, F>(toml_str: &str, table_resolver: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<&'a str>,
    {
        let raw_val: toml::Value = toml::from_str(toml_str)?;
        if let Some((path, bad)) = crate::sample::find_non_finite_toml_float(&raw_val, "") {
            let pack_label = raw_val
                .get("id")
                .and_then(toml::Value::as_str)
                .unwrap_or("<unknown>")
                .to_string();
            return Err(XsecError::InvalidPack {
                pack: pack_label,
                reason: format!("non-finite float ({bad}) at TOML key '{path}' is not allowed"),
            });
        }
        let json_val = serde_json::to_value(raw_val)?;
        Self::from_json_value(toml_str, json_val, table_resolver)
    }

    /// Parse a pack from JSON text with optional relative CSV table lookup.
    pub fn from_json_str<'a, F>(json_str: &str, table_resolver: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<&'a str>,
    {
        let json_val: serde_json::Value = serde_json::from_str(json_str)?;
        Self::from_json_value(json_str, json_val, table_resolver)
    }

    fn from_json_value<'a, F>(
        raw_text: &str,
        mut value: serde_json::Value,
        table_resolver: F,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<&'a str>,
    {
        // Peek schema BEFORE strict `deny_unknown_fields` deserialization so future schemas
        // (e.g. `xsec-pack/1`) always report "unsupported schema" rather than "unknown field".
        if let Some(schema_str) = value.get("schema").and_then(serde_json::Value::as_str) {
            if schema_str != "xsec-pack/0" {
                let pack_label = value
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<pack>")
                    .to_string();
                return Err(XsecError::InvalidPack {
                    pack: pack_label,
                    reason: format!("unsupported schema '{schema_str}', expected 'xsec-pack/0'"),
                });
            }
        }

        let extensions = strip_x_extensions(&mut value)?;
        let raw: RawPack = serde_json::from_value(value).map_err(|e| XsecError::InvalidPack {
            pack: "<pack>".to_string(),
            reason: format!("strict schema validation failed: {e}"),
        })?;

        if raw.schema != "xsec-pack/0" {
            return Err(XsecError::InvalidPack {
                pack: raw.id,
                reason: format!(
                    "unsupported schema '{}', expected 'xsec-pack/0'",
                    raw.schema
                ),
            });
        }
        validate_slug(&raw.id)?;
        if raw.edition.trim().is_empty() {
            return Err(XsecError::InvalidPack {
                pack: raw.id,
                reason: "edition must be non-empty".to_string(),
            });
        }
        if raw.license.trim().is_empty() {
            return Err(XsecError::InvalidPack {
                pack: raw.id,
                reason: "license must be non-empty".to_string(),
            });
        }

        let mut sources = BTreeMap::new();
        for src in raw.sources {
            if sources.insert(src.key.clone(), src.clone()).is_some() {
                return Err(XsecError::InvalidPack {
                    pack: raw.id,
                    reason: format!("duplicate [[source]] key '{}'", src.key),
                });
            }
        }

        let mut loaded_tables: BTreeMap<String, &'a str> = BTreeMap::new();

        let mut processes = Vec::with_capacity(raw.processes.len());
        for rp in raw.processes {
            if !sources.contains_key(&rp.source) {
                return Err(XsecError::InvalidPack {
                    pack: raw.id.clone(),
                    reason: format!(
                        "process '{}' references unknown source '{}'",
                        rp.id, rp.source
                    ),
                });
            }
            for mr in &rp.method_refs {
                if !sources.contains_key(mr) {
                    return Err(XsecError::InvalidPack {
                        pack: raw.id.clone(),
                        reason: format!(
                            "process '{}' method_refs references unknown source '{mr}'",
                            rp.id
                        ),
                    });
                }
            }
            processes.push(build_process(
                &raw.id,
                &raw.edition,
                rp,
                &table_resolver,
                &mut loaded_tables,
            )?);
        }

        let mut branching_ratios = Vec::with_capacity(raw.branching_ratios.len());
        for rb in raw.branching_ratios {
            if !sources.contains_key(&rb.source) {
                return Err(XsecError::InvalidPack {
                    pack: raw.id.clone(),
                    reason: format!("br '{}' references unknown source '{}'", rb.id, rb.source),
                });
            }
            for mr in &rb.method_refs {
                if !sources.contains_key(mr) {
                    return Err(XsecError::InvalidPack {
                        pack: raw.id.clone(),
                        reason: format!(
                            "br '{}' method_refs references unknown source '{mr}'",
                            rb.id
                        ),
                    });
                }
            }
            branching_ratios.push(build_br(
                &raw.id,
                &raw.edition,
                rb,
                &table_resolver,
                &mut loaded_tables,
            )?);
        }

        let content_sha256 = compute_pack_content_sha256(raw_text, &loaded_tables);

        let default_scope = if raw.superseded_by.is_some() {
            // Backward-compatible xsec-pack/0 default: inline `superseded_by` supersedes
            // production cross sections only (leaving BR-only references unaffected unless
            // explicitly overridden via `Pack::with_supersession` / `PackRegistry::set_supersession`).
            SupersessionScope::ProcessesOnly
        } else {
            SupersessionScope::All
        };

        Ok(Self {
            schema: raw.schema,
            id: raw.id,
            edition: raw.edition,
            license: raw.license,
            superseded_by: raw.superseded_by,
            supersession_scope: default_scope,
            content_sha256,
            sources,
            processes,
            branching_ratios,
            extensions,
        })
    }

    /// Attach or update supersession metadata strictly outside `content_sha256`.
    pub fn with_supersession(
        mut self,
        superseded_by: impl Into<String>,
        scope: SupersessionScope,
    ) -> Self {
        self.superseded_by = Some(superseded_by.into());
        self.supersession_scope = scope;
        self
    }

    /// Whether the given process slug at `sqrt_s` is marked superseded in this pack.
    pub fn is_process_superseded(&self, slug: &str, sqrt_s: SqrtSGeV) -> bool {
        self.superseded_by.is_some() && self.supersession_scope.supersedes_process(slug, sqrt_s)
    }

    /// Whether the given branching-ratio slug is marked superseded in this pack.
    pub fn is_br_superseded(&self, slug: &str) -> bool {
        self.superseded_by.is_some() && self.supersession_scope.supersedes_br(slug)
    }
}

fn compute_pack_content_sha256(raw_text: &str, tables: &BTreeMap<String, &str>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_text.as_bytes());
    for (rel_name, csv_text) in tables {
        hasher.update(b"\0");
        hasher.update(rel_name.as_bytes());
        hasher.update(b"\0");
        hasher.update(csv_text.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Strip `x-*` extension fields recursively from objects so `deny_unknown_fields` rejects all real typos.
pub(crate) fn strip_x_extensions(
    val: &mut serde_json::Value,
) -> Result<BTreeMap<String, serde_json::Value>> {
    let mut top_ext = BTreeMap::new();
    if let serde_json::Value::Object(map) = val {
        let ext_keys: Vec<String> = map
            .keys()
            .filter(|k| k.starts_with("x-"))
            .cloned()
            .collect();
        for k in ext_keys {
            if let Some(v) = map.remove(&k) {
                top_ext.insert(k, v);
            }
        }
        for v in map.values_mut() {
            strip_nested_x(v);
        }
    }
    Ok(top_ext)
}

fn strip_nested_x(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            map.retain(|k, _| !k.starts_with("x-"));
            for v in map.values_mut() {
                strip_nested_x(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                strip_nested_x(v);
            }
        }
        _ => {}
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPack {
    schema: String,
    id: String,
    edition: String,
    license: String,
    #[serde(default)]
    superseded_by: Option<String>,
    #[serde(default, rename = "source")]
    sources: Vec<SourceEntry>,
    #[serde(default, rename = "process")]
    processes: Vec<RawProcess>,
    #[serde(default, rename = "br")]
    branching_ratios: Vec<RawBr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUncPair {
    down: f64,
    up: f64,
    #[serde(default)]
    correlation: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScalarUnc {
    kind: UncKind,
    total_rule: TotalRule,
    #[serde(default)]
    total: Option<RawUncPair>,
    #[serde(default)]
    scale: Option<RawUncPair>,
    #[serde(default)]
    pdf: Option<RawUncPair>,
    #[serde(default)]
    alphas: Option<RawUncPair>,
    #[serde(default)]
    pdf_alphas: Option<RawUncPair>,
    #[serde(default)]
    m_top: Option<RawUncPair>,
    #[serde(default)]
    ew: Option<RawUncPair>,
    #[serde(default)]
    mc_stat: Option<RawUncPair>,
    #[serde(default)]
    extra: BTreeMap<String, RawUncPair>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGridUncSpec {
    kind: UncKind,
    total_rule: TotalRule,
    #[serde(default)]
    correlations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProcess {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    sqrt_s_tev: f64,
    #[serde(default = "default_initial")]
    initial: String,
    cc: ChargeConjugate,
    order: Order,
    #[serde(default)]
    inputs: Inputs,
    #[serde(default)]
    ew: EwTreatment,
    #[serde(default)]
    includes: Vec<IncludeTag>,
    source: String,
    #[serde(default)]
    method_refs: Vec<String>,
    #[serde(default)]
    symbol: Option<String>,
    #[serde(default)]
    origin: Option<EntryOrigin>,
    unit: XsecUnit,
    #[serde(default)]
    signed: bool,
    // Scalar form:
    #[serde(default)]
    value: Option<f64>,
    #[serde(default)]
    unc: Option<serde_json::Value>,
    // Grid form:
    #[serde(default)]
    axes: Vec<AxisSpec>,
    #[serde(default)]
    interp: InterpMethod,
    #[serde(default)]
    columns: Vec<String>,
    #[serde(default)]
    points: Option<Vec<Vec<f64>>>,
    #[serde(default)]
    table: Option<String>,
}

fn default_initial() -> String {
    "pp".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBr {
    id: String,
    source: String,
    #[serde(default = "default_br_source_tag")]
    br_source: String,
    #[serde(default)]
    method_refs: Vec<String>,
    #[serde(default)]
    symbol: Option<String>,
    #[serde(default)]
    origin: Option<EntryOrigin>,
    #[serde(default)]
    value: Option<f64>,
    #[serde(default)]
    unc: Option<serde_json::Value>,
    #[serde(default)]
    axes: Vec<AxisSpec>,
    #[serde(default)]
    interp: InterpMethod,
    #[serde(default)]
    columns: Vec<String>,
    #[serde(default)]
    points: Option<Vec<Vec<f64>>>,
    #[serde(default)]
    table: Option<String>,
}

fn default_br_source_tag() -> String {
    "pdg".to_string()
}

fn build_scalar_unc(raw: RawScalarUnc, central: f64) -> Result<TheoryUnc> {
    let given_total = match raw.total {
        Some(t) => Some(raw.kind.to_asym_rel(t.down, t.up, central)?),
        None => None,
    };
    let mut components = BTreeMap::new();
    let named = [
        ("scale", raw.scale),
        ("pdf", raw.pdf),
        ("alphas", raw.alphas),
        ("pdf_alphas", raw.pdf_alphas),
        ("m_top", raw.m_top),
        ("ew", raw.ew),
        ("mc_stat", raw.mc_stat),
    ];
    for (name, opt) in named {
        if let Some(p) = opt {
            let rel = raw.kind.to_asym_rel(p.down, p.up, central)?;
            components.insert(
                name.to_string(),
                UncComponent::new(rel.down, rel.up, p.correlation)?,
            );
        }
    }
    for (name, p) in raw.extra {
        let rel = raw.kind.to_asym_rel(p.down, p.up, central)?;
        components.insert(name, UncComponent::new(rel.down, rel.up, p.correlation)?);
    }
    TheoryUnc::new(raw.total_rule, given_total, components)
}

fn build_process<'a, F>(
    pack_id: &str,
    edition: &str,
    rp: RawProcess,
    table_resolver: &F,
    loaded_tables: &mut BTreeMap<String, &'a str>,
) -> Result<Process>
where
    F: Fn(&str) -> Option<&'a str>,
{
    let id = ProcessId::new(pack_id, rp.id)?;
    let sqrt_s = SqrtSGeV::from_tev(rp.sqrt_s_tev)?;

    let grid = if rp.axes.is_empty() {
        let val = rp.value.ok_or_else(|| XsecError::InvalidPack {
            pack: pack_id.to_string(),
            reason: format!("scalar process '{id}' requires 'value'"),
        })?;
        let xsec = if rp.signed {
            CrossSection::from_unit_signed(val, rp.unit)?
        } else {
            CrossSection::from_unit(val, rp.unit)?
        };
        let unc = match rp.unc {
            Some(v) => {
                let raw_unc: RawScalarUnc =
                    serde_json::from_value(v).map_err(|e| XsecError::InvalidPack {
                        pack: pack_id.to_string(),
                        reason: format!("invalid scalar unc on '{id}': {e}"),
                    })?;
                build_scalar_unc(raw_unc, val)?
            }
            None => TheoryUnc::zero(),
        };
        ProcessGrid::Scalar(GridDatum { xsec, unc })
    } else {
        let unc_spec: Option<RawGridUncSpec> = match rp.unc {
            Some(v) => Some(
                serde_json::from_value(v).map_err(|e| XsecError::InvalidPack {
                    pack: pack_id.to_string(),
                    reason: format!("invalid grid unc spec on '{id}': {e}"),
                })?,
            ),
            None => None,
        };
        let (cols, rows) = load_table_rows(
            pack_id,
            &id.to_string(),
            &rp.columns,
            rp.points,
            rp.table.as_deref(),
            table_resolver,
            loaded_tables,
        )?;
        let parsed = parse_grid_rows(
            pack_id,
            &id.to_string(),
            &rp.axes,
            &cols,
            &rows,
            rp.unit,
            rp.signed,
            unc_spec.as_ref(),
        )?;

        if rp.axes.len() == 1 {
            let xs: Vec<f64> = parsed.iter().map(|(c, _)| c[0]).collect();
            let data: Vec<GridDatum> = parsed.into_iter().map(|(_, d)| d).collect();
            ProcessGrid::Grid1D(Grid1D::new(rp.axes[0].clone(), rp.interp, xs, data)?)
        } else if rp.interp == InterpMethod::None {
            ProcessGrid::DiscreteND(DiscreteGrid::from_points(
                &id.to_string(),
                rp.axes,
                &parsed,
            )?)
        } else {
            let rect = RectilinearGrid::try_from_points(
                &id.to_string(),
                rp.axes.clone(),
                rp.interp,
                &parsed,
            )?;
            if !rect.is_complete_tensor() {
                // Sparse/triangular N-D grid: in v0.1 only exact node lookup (`interp = "none"`) is supported.
                return Err(XsecError::InvalidPack {
                    pack: pack_id.to_string(),
                    reason: format!(
                        "process '{id}' is not a full tensor grid; set interp = 'none' for exact node lookup (scattered 2D interpolation is scheduled for v0.3)"
                    ),
                });
            }
            ProcessGrid::RectilinearND(rect)
        }
    };

    Ok(Process {
        id,
        edition: edition.to_string(),
        aliases: rp.aliases,
        sqrt_s,
        initial: rp.initial,
        cc: rp.cc,
        order: rp.order,
        inputs: rp.inputs,
        ew: rp.ew,
        includes: rp.includes,
        source: rp.source,
        method_refs: rp.method_refs,
        symbol: rp.symbol,
        origin: rp.origin,
        native_unit: rp.unit,
        grid,
    })
}

fn build_br<'a, F>(
    pack_id: &str,
    edition: &str,
    rb: RawBr,
    table_resolver: &F,
    loaded_tables: &mut BTreeMap<String, &'a str>,
) -> Result<BranchingRatio>
where
    F: Fn(&str) -> Option<&'a str>,
{
    let id = ProcessId::new(pack_id, rb.id)?;
    let value = if rb.axes.is_empty() {
        let v = rb.value.ok_or_else(|| XsecError::InvalidPack {
            pack: pack_id.to_string(),
            reason: format!("scalar br '{id}' requires 'value'"),
        })?;
        if !v.is_finite() || v <= 0.0 || v > 1.0 {
            return Err(XsecError::InvalidValue {
                field: "branching_ratio",
                value: v,
                reason: "must be in (0, 1]",
            });
        }
        let unc = match rb.unc {
            Some(uv) => {
                let raw_unc: RawScalarUnc =
                    serde_json::from_value(uv).map_err(|e| XsecError::InvalidPack {
                        pack: pack_id.to_string(),
                        reason: format!("invalid br unc on '{id}': {e}"),
                    })?;
                build_scalar_unc(raw_unc, v)?
            }
            None => TheoryUnc::zero(),
        };
        BranchingRatioGrid::Scalar { value: v, unc }
    } else {
        if rb.axes.len() != 1 {
            return Err(XsecError::InvalidPack {
                pack: pack_id.to_string(),
                reason: format!("br '{id}' supports 0D or 1D grids only"),
            });
        }
        let unc_spec: Option<RawGridUncSpec> = match rb.unc {
            Some(v) => Some(
                serde_json::from_value(v).map_err(|e| XsecError::InvalidPack {
                    pack: pack_id.to_string(),
                    reason: format!("invalid br grid unc on '{id}': {e}"),
                })?,
            ),
            None => None,
        };
        let (cols, rows) = load_table_rows(
            pack_id,
            &id.to_string(),
            &rb.columns,
            rb.points,
            rb.table.as_deref(),
            table_resolver,
            loaded_tables,
        )?;
        let parsed = parse_grid_rows(
            pack_id,
            &id.to_string(),
            &rb.axes,
            &cols,
            &rows,
            XsecUnit::Pb, // temporary dimensionless carrier
            false,
            unc_spec.as_ref(),
        )?;
        let mut nodes_x = Vec::with_capacity(parsed.len());
        let mut nodes_val = Vec::with_capacity(parsed.len());
        let mut nodes_unc = Vec::with_capacity(parsed.len());
        for (coords, datum) in parsed {
            let v = datum.xsec.pb();
            if v > 1.0 {
                return Err(XsecError::InvalidValue {
                    field: "branching_ratio",
                    value: v,
                    reason: "must be <= 1.0",
                });
            }
            nodes_x.push(coords[0]);
            nodes_val.push(v);
            nodes_unc.push(datum.unc);
        }
        BranchingRatioGrid::Grid1D {
            axis: rb.axes[0].clone(),
            interp: rb.interp,
            nodes_x,
            nodes_val,
            nodes_unc,
        }
    };

    Ok(BranchingRatio {
        id,
        edition: edition.to_string(),
        source: rb.source,
        br_source_tag: rb.br_source,
        method_refs: rb.method_refs,
        symbol: rb.symbol,
        origin: rb.origin,
        value,
    })
}

fn load_table_rows<'a, F>(
    pack_id: &str,
    proc_id: &str,
    inline_columns: &[String],
    inline_points: Option<Vec<Vec<f64>>>,
    table_path: Option<&str>,
    table_resolver: &F,
    loaded_tables: &mut BTreeMap<String, &'a str>,
) -> Result<(Vec<String>, Vec<Vec<f64>>)>
where
    F: Fn(&str) -> Option<&'a str>,
{
    match (inline_points, table_path) {
        (Some(pts), None) => Ok((inline_columns.to_vec(), pts)),
        (None, Some(rel_path)) => {
            let csv_text = table_resolver(rel_path).ok_or_else(|| XsecError::InvalidCsv {
                table: rel_path.to_string(),
                reason: format!("referenced CSV table not found for '{proc_id}'"),
            })?;
            loaded_tables.insert(rel_path.to_string(), csv_text);
            parse_numeric_csv(rel_path, csv_text)
        }
        (Some(_), Some(_)) => Err(XsecError::InvalidPack {
            pack: pack_id.to_string(),
            reason: format!("'{proc_id}' cannot specify both inline 'points' and external 'table'"),
        }),
        (None, None) => Err(XsecError::InvalidPack {
            pack: pack_id.to_string(),
            reason: format!("grid '{proc_id}' requires either 'points' or 'table'"),
        }),
    }
}

fn parse_numeric_csv(table_name: &str, text: &str) -> Result<(Vec<String>, Vec<Vec<f64>>)> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines.next().ok_or_else(|| XsecError::InvalidCsv {
        table: table_name.to_string(),
        reason: "empty CSV file".to_string(),
    })?;
    if header_line.trim_start().starts_with('#') {
        return Err(XsecError::InvalidCsv {
            table: table_name.to_string(),
            reason: "CSV tables must not contain '#' comment lines".to_string(),
        });
    }
    let columns: Vec<String> = header_line
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let mut rows = Vec::new();
    for (idx, line) in lines.enumerate() {
        if line.trim_start().starts_with('#') {
            return Err(XsecError::InvalidCsv {
                table: table_name.to_string(),
                reason: format!("comment line '#' forbidden at data row {}", idx + 1),
            });
        }
        let vals: Vec<f64> = line
            .split(',')
            .map(|tok| {
                tok.trim()
                    .parse::<f64>()
                    .map_err(|_| XsecError::InvalidCsv {
                        table: table_name.to_string(),
                        reason: format!("non-numeric cell '{tok}' at row {}", idx + 1),
                    })
            })
            .collect::<Result<_>>()?;
        if vals.len() != columns.len() {
            return Err(XsecError::InvalidCsv {
                table: table_name.to_string(),
                reason: format!(
                    "row {} has {} columns, header has {}",
                    idx + 1,
                    vals.len(),
                    columns.len()
                ),
            });
        }
        rows.push(vals);
    }
    Ok((columns, rows))
}

fn is_known_grid_unc_stem(stem: &str, unc_spec: Option<&RawGridUncSpec>) -> bool {
    KNOWN_GRID_UNC_COMPONENTS.contains(&stem)
        || unc_spec.is_some_and(|spec| spec.correlations.contains_key(stem))
}

#[allow(clippy::too_many_arguments)]
fn parse_grid_rows(
    pack_id: &str,
    proc_id: &str,
    axes: &[AxisSpec],
    columns: &[String],
    rows: &[Vec<f64>],
    unit: XsecUnit,
    signed: bool,
    unc_spec: Option<&RawGridUncSpec>,
) -> Result<Vec<(Vec<f64>, GridDatum)>> {
    let col_index: BTreeMap<&str, usize> = columns
        .iter()
        .enumerate()
        .map(|(i, c)| (c.as_str(), i))
        .collect();

    let mut axis_col_idxs = Vec::with_capacity(axes.len());
    for ax in axes {
        let Some(&i) = col_index.get(ax.name.as_str()) else {
            return Err(XsecError::InvalidPack {
                pack: pack_id.to_string(),
                reason: format!("grid '{proc_id}' missing column for axis '{}'", ax.name),
            });
        };
        axis_col_idxs.push(i);
    }

    let val_idx = col_index
        .get("xsec")
        .or_else(|| col_index.get("br"))
        .or_else(|| col_index.get("value"))
        .copied()
        .ok_or_else(|| XsecError::InvalidPack {
            pack: pack_id.to_string(),
            reason: format!("grid '{proc_id}' missing 'xsec' / 'br' / 'value' column"),
        })?;

    // Discover and validate uncertainty columns (`total_down`/`total_up`, `<comp>_down`/`<comp>_up`,
    // or symmetric `<comp>`), rejecting any unknown/typo column name loudly.
    let mut comp_pairs: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut total_pair: Option<(usize, usize)> = None;
    for (name, &idx) in &col_index {
        if *name == "xsec" || *name == "br" || *name == "value" {
            continue;
        }
        if axes.iter().any(|a| a.name == *name) {
            continue;
        }
        if let Some(stem) = name.strip_suffix("_down") {
            if !is_known_grid_unc_stem(stem, unc_spec) {
                return Err(XsecError::InvalidPack {
                    pack: pack_id.to_string(),
                    reason: format!(
                        "grid '{proc_id}' has unrecognized uncertainty column '{name}' (unknown component '{stem}')"
                    ),
                });
            }
            let up_name = format!("{stem}_up");
            let up_idx =
                *col_index
                    .get(up_name.as_str())
                    .ok_or_else(|| XsecError::InvalidPack {
                        pack: pack_id.to_string(),
                        reason: format!("column '{name}' requires matching '{up_name}'"),
                    })?;
            if stem == "total" {
                total_pair = Some((idx, up_idx));
            } else {
                comp_pairs.insert(stem.to_string(), (idx, up_idx));
            }
        } else if let Some(stem) = name.strip_suffix("_up") {
            if !is_known_grid_unc_stem(stem, unc_spec) {
                return Err(XsecError::InvalidPack {
                    pack: pack_id.to_string(),
                    reason: format!(
                        "grid '{proc_id}' has unrecognized uncertainty column '{name}' (unknown component '{stem}')"
                    ),
                });
            }
            let dn_name = format!("{stem}_down");
            if !col_index.contains_key(dn_name.as_str()) {
                return Err(XsecError::InvalidPack {
                    pack: pack_id.to_string(),
                    reason: format!("column '{name}' requires matching '{dn_name}'"),
                });
            }
        } else if *name == "total" {
            total_pair = Some((idx, idx));
        } else if is_known_grid_unc_stem(name, unc_spec) {
            comp_pairs.insert((*name).to_string(), (idx, idx));
        } else {
            return Err(XsecError::InvalidPack {
                pack: pack_id.to_string(),
                reason: format!(
                    "grid '{proc_id}' has unrecognized column '{name}' (not an axis, value, or recognized uncertainty component)"
                ),
            });
        }
    }

    let mut out = Vec::with_capacity(rows.len());
    for (r_idx, row) in rows.iter().enumerate() {
        if row.len() != columns.len() {
            return Err(XsecError::InvalidPack {
                pack: pack_id.to_string(),
                reason: format!(
                    "grid '{proc_id}' row {r_idx} has {} values, expected {}",
                    row.len(),
                    columns.len()
                ),
            });
        }
        let coords: Vec<f64> = axis_col_idxs.iter().map(|&i| row[i]).collect();
        let val = row[val_idx];
        let xsec = if signed {
            CrossSection::from_unit_signed(val, unit)?
        } else {
            CrossSection::from_unit(val, unit)?
        };
        let unc = match unc_spec {
            Some(spec) => {
                let given_total = match total_pair {
                    Some((di, ui)) => Some(spec.kind.to_asym_rel(row[di], row[ui], val)?),
                    None => None,
                };
                let mut components = BTreeMap::new();
                for (comp_name, &(di, ui)) in &comp_pairs {
                    let rel = spec.kind.to_asym_rel(row[di], row[ui], val)?;
                    let corr = spec.correlations.get(comp_name).cloned();
                    components.insert(
                        comp_name.clone(),
                        UncComponent::new(rel.down, rel.up, corr)?,
                    );
                }
                TheoryUnc::new(spec.total_rule, given_total, components)?
            }
            None => {
                if total_pair.is_some() || !comp_pairs.is_empty() {
                    return Err(XsecError::InvalidPack {
                        pack: pack_id.to_string(),
                        reason: format!(
                            "grid '{proc_id}' has uncertainty columns but no 'unc' specification"
                        ),
                    });
                }
                TheoryUnc::zero()
            }
        };
        out.push((coords, GridDatum { xsec, unc }));
    }
    Ok(out)
}
