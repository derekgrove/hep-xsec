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
use crate::util::hex;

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

const VALUE_COLUMNS: [&str; 3] = ["xsec", "br", "value"];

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
    /// Canonical string identifier used in serialized files, reports, CLI output, and Python.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::ProcessesOnly => "processes_only",
            Self::BranchingRatiosOnly => "branching_ratios_only",
            Self::Scoped { .. } => "scoped",
        }
    }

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
                process_slugs.contains(slug)
                    && (sqrt_s_gev.is_empty() || sqrt_s_gev.contains(&sqrt_s.gev()))
            }
        }
    }

    /// Whether this scope marks the given branching-ratio slug as superseded.
    pub fn supersedes_br(&self, slug: &str) -> bool {
        match self {
            Self::All | Self::BranchingRatiosOnly => true,
            Self::ProcessesOnly => false,
            Self::Scoped { br_slugs, .. } => br_slugs.contains(slug),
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
        if let Some((path, bad)) = crate::sample::find_non_finite_toml_float(&raw_val) {
            let pack_label = raw_val.get("id").and_then(toml::Value::as_str);
            return Err(XsecError::pack(
                pack_label.unwrap_or("<unknown>"),
                format!("non-finite float ({bad}) at TOML key '{path}' is not allowed"),
            ));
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
        // Check the schema BEFORE strict `deny_unknown_fields` deserialization so future schemas
        // (e.g. `xsec-pack/1`) always report "unsupported schema" rather than "unknown field".
        let text_field = |key| value.get(key).and_then(serde_json::Value::as_str);
        if let Some(schema) = text_field("schema").filter(|&schema| schema != "xsec-pack/0") {
            return Err(XsecError::pack(
                text_field("id").unwrap_or("<pack>"),
                format!("unsupported schema '{schema}', expected 'xsec-pack/0'"),
            ));
        }

        let extensions = strip_x_extensions(&mut value);
        let raw: RawPack = serde_json::from_value(value).map_err(|e| {
            XsecError::pack("<pack>", format!("strict schema validation failed: {e}"))
        })?;
        validate_slug(&raw.id)?;
        for (field, text) in [("edition", &raw.edition), ("license", &raw.license)] {
            if text.trim().is_empty() {
                return Err(XsecError::pack(
                    &raw.id,
                    format!("{field} must be non-empty"),
                ));
            }
        }

        let mut sources = BTreeMap::new();
        for source in raw.sources {
            if let Some(duplicate) = sources.insert(source.key.clone(), source) {
                return Err(XsecError::pack(
                    &raw.id,
                    format!("duplicate [[source]] key '{}'", duplicate.key),
                ));
            }
        }

        let mut entries = EntryBuilder {
            pack_id: &raw.id,
            edition: &raw.edition,
            sources: &sources,
            table_resolver,
            tables: BTreeMap::new(),
        };
        let processes = raw
            .processes
            .into_iter()
            .map(|process| entries.process(process))
            .collect::<Result<_>>()?;
        let branching_ratios = raw
            .branching_ratios
            .into_iter()
            .map(|br| entries.branching_ratio(br))
            .collect::<Result<_>>()?;
        let content_sha256 = compute_pack_content_sha256(raw_text, &entries.tables);

        let supersession_scope = if raw.superseded_by.is_some() {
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
            supersession_scope,
            content_sha256,
            sources,
            processes,
            branching_ratios,
            extensions,
        })
    }

    /// `pack@edition:slug`, which resolves to this edition only.
    pub(crate) fn pinned_ref(&self, slug: &str) -> String {
        format!("{}@{}:{slug}", self.id, self.edition)
    }

    pub(crate) fn find_process(&self, slug: &str, sqrt_s_gev: u32) -> Option<&Process> {
        self.processes
            .iter()
            .find(|p| p.id.slug == slug && p.sqrt_s.gev() == sqrt_s_gev)
    }

    /// The recorded sources behind an entry: its own, then its method references.
    pub(crate) fn cited_sources<'a>(
        &'a self,
        source: &'a String,
        method_refs: &'a [String],
    ) -> impl Iterator<Item = &'a SourceEntry> {
        std::iter::once(source)
            .chain(method_refs)
            .filter_map(|key| self.sources.get(key))
    }

    /// The same sources by key, as a report records them.
    pub(crate) fn cited_source_map(
        &self,
        source: &String,
        method_refs: &[String],
    ) -> BTreeMap<String, SourceEntry> {
        // Inserting a few entries directly is faster than `collect`, which sorts them in a `Vec` first.
        let mut sources = BTreeMap::new();
        for source in self.cited_sources(source, method_refs) {
            sources.insert(source.key.clone(), source.clone());
        }
        sources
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
    hasher.update(raw_text);
    for (rel_name, csv_text) in tables {
        hasher.update(b"\0");
        hasher.update(rel_name);
        hasher.update(b"\0");
        hasher.update(csv_text);
    }
    hex(hasher.finalize())
}

/// Strip `x-*` extension fields recursively from objects so `deny_unknown_fields` rejects all real typos.
///
/// Returns the top-level extensions; nested ones are dropped.
pub(crate) fn strip_x_extensions(
    val: &mut serde_json::Value,
) -> BTreeMap<String, serde_json::Value> {
    let mut extensions = BTreeMap::new();
    if let serde_json::Value::Object(map) = &mut *val {
        map.retain(|key, item| {
            let is_extension = key.starts_with("x-");
            if is_extension {
                extensions.insert(key.clone(), item.take());
            }
            !is_extension
        });
    }
    strip_nested_x(val);
    extensions
}

fn strip_nested_x(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            map.retain(|k, _| !k.starts_with("x-"));
            map.values_mut().for_each(strip_nested_x);
        }
        serde_json::Value::Array(arr) => arr.iter_mut().for_each(strip_nested_x),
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
    let kind = raw.kind;
    let given_total = raw
        .total
        .map(|total| kind.to_asym_rel(total.down, total.up, central))
        .transpose()?;
    let named = [
        ("scale", raw.scale),
        ("pdf", raw.pdf),
        ("alphas", raw.alphas),
        ("pdf_alphas", raw.pdf_alphas),
        ("m_top", raw.m_top),
        ("ew", raw.ew),
        ("mc_stat", raw.mc_stat),
    ];
    let components = named
        .into_iter()
        .filter_map(|(name, pair)| Some((name.to_string(), pair?)))
        .chain(raw.extra)
        .map(|(name, pair)| {
            let rel = kind.to_asym_rel(pair.down, pair.up, central)?;
            Ok((name, UncComponent::new(rel.down, rel.up, pair.correlation)?))
        })
        .collect::<Result<_>>()?;
    TheoryUnc::new(raw.total_rule, given_total, components)
}

/// Raw grid input (inline points or external CSV path) and parsing metadata.
struct RawGrid<'r> {
    axes: &'r [AxisSpec],
    columns: Vec<String>,
    points: Option<Vec<Vec<f64>>>,
    table: Option<String>,
    unit: XsecUnit,
    signed: bool,
    unc: Option<RawGridUncSpec>,
}

/// Converts raw pack entries into validated entries, recording every loaded CSV table for hashing.
struct EntryBuilder<'p, 'a, F> {
    pack_id: &'p str,
    edition: &'p str,
    sources: &'p BTreeMap<String, SourceEntry>,
    table_resolver: F,
    tables: BTreeMap<String, &'a str>,
}

impl<'a, F> EntryBuilder<'_, 'a, F>
where
    F: Fn(&str) -> Option<&'a str>,
{
    fn error(&self, reason: impl Into<String>) -> XsecError {
        XsecError::pack(self.pack_id, reason)
    }

    fn check_sources(&self, entry: &str, source: &str, method_refs: &[String]) -> Result<()> {
        if !self.sources.contains_key(source) {
            return Err(self.error(format!("{entry} references unknown source '{source}'")));
        }
        match method_refs
            .iter()
            .find(|&key| !self.sources.contains_key(key))
        {
            Some(key) => Err(self.error(format!(
                "{entry} method_refs references unknown source '{key}'"
            ))),
            None => Ok(()),
        }
    }

    /// Deserialize an entry's `unc` table; `what` names it in the error message.
    fn parse_unc<T: serde::de::DeserializeOwned>(
        &self,
        unc: Option<serde_json::Value>,
        what: &str,
        id: &ProcessId,
    ) -> Result<Option<T>> {
        unc.map(serde_json::from_value)
            .transpose()
            .map_err(|e| self.error(format!("invalid {what} on '{id}': {e}")))
    }

    fn process(&mut self, raw: RawProcess) -> Result<Process> {
        self.check_sources(
            &format!("process '{}'", raw.id),
            &raw.source,
            &raw.method_refs,
        )?;
        let id = ProcessId::new(self.pack_id, raw.id)?;
        let sqrt_s = SqrtSGeV::from_tev(raw.sqrt_s_tev)?;

        let grid = if raw.axes.is_empty() {
            let value = raw
                .value
                .ok_or_else(|| self.error(format!("scalar process '{id}' requires 'value'")))?;
            let xsec = CrossSection::from_unit_with_sign(value, raw.unit, raw.signed)?;
            let unc = match self.parse_unc(raw.unc, "scalar unc", &id)? {
                Some(unc) => build_scalar_unc(unc, value)?,
                None => TheoryUnc::zero(),
            };
            ProcessGrid::Scalar(GridDatum { xsec, unc })
        } else {
            let points = self.grid_points(
                &id,
                RawGrid {
                    axes: &raw.axes,
                    columns: raw.columns,
                    points: raw.points,
                    table: raw.table,
                    unit: raw.unit,
                    signed: raw.signed,
                    unc: self.parse_unc(raw.unc, "grid unc spec", &id)?,
                },
            )?;
            self.process_grid(&id, raw.axes, raw.interp, points)?
        };

        Ok(Process {
            id,
            edition: self.edition.to_string(),
            aliases: raw.aliases,
            sqrt_s,
            initial: raw.initial,
            cc: raw.cc,
            order: raw.order,
            inputs: raw.inputs,
            ew: raw.ew,
            includes: raw.includes,
            source: raw.source,
            method_refs: raw.method_refs,
            symbol: raw.symbol,
            origin: raw.origin,
            native_unit: raw.unit,
            grid,
        })
    }

    fn process_grid(
        &self,
        id: &ProcessId,
        axes: Vec<AxisSpec>,
        interp: InterpMethod,
        points: Vec<(Vec<f64>, GridDatum)>,
    ) -> Result<ProcessGrid> {
        if let [axis] = &axes[..] {
            let (xs, data) = points.into_iter().map(|(c, datum)| (c[0], datum)).unzip();
            return Grid1D::new(axis.clone(), interp, xs, data).map(ProcessGrid::Grid1D);
        }
        let name = id.to_string();
        if interp == InterpMethod::None {
            return DiscreteGrid::from_points(&name, axes, &points).map(ProcessGrid::DiscreteND);
        }
        let grid = RectilinearGrid::try_from_points(&name, axes, interp, &points)?;
        if !grid.is_complete_tensor() {
            // Sparse/triangular N-D grid: in v0.1 only exact node lookup (`interp = "none"`) is supported.
            return Err(self.error(format!(
                "process '{id}' is not a full tensor grid; set interp = 'none' for exact node lookup (scattered 2D interpolation is scheduled for v0.3)"
            )));
        }
        Ok(ProcessGrid::RectilinearND(grid))
    }

    fn branching_ratio(&mut self, raw: RawBr) -> Result<BranchingRatio> {
        self.check_sources(&format!("br '{}'", raw.id), &raw.source, &raw.method_refs)?;
        let id = ProcessId::new(self.pack_id, raw.id)?;
        let out_of_range = |value, reason| Err(XsecError::value("branching_ratio", value, reason));

        let value = if raw.axes.is_empty() {
            let value = raw
                .value
                .ok_or_else(|| self.error(format!("scalar br '{id}' requires 'value'")))?;
            if !value.is_finite() || value <= 0.0 || value > 1.0 {
                return out_of_range(value, "must be in (0, 1]");
            }
            let unc = match self.parse_unc(raw.unc, "br unc", &id)? {
                Some(unc) => build_scalar_unc(unc, value)?,
                None => TheoryUnc::zero(),
            };
            BranchingRatioGrid::Scalar { value, unc }
        } else {
            let [axis] = &raw.axes[..] else {
                return Err(self.error(format!("br '{id}' supports 0D or 1D grids only")));
            };
            let points = self.grid_points(
                &id,
                RawGrid {
                    axes: &raw.axes,
                    columns: raw.columns,
                    points: raw.points,
                    table: raw.table,
                    unit: XsecUnit::Pb, // temporary dimensionless carrier
                    signed: false,
                    unc: self.parse_unc(raw.unc, "br grid unc", &id)?,
                },
            )?;
            let mut nodes_x = Vec::with_capacity(points.len());
            let mut nodes_val = Vec::with_capacity(points.len());
            let mut nodes_unc = Vec::with_capacity(points.len());
            for (coords, datum) in points {
                let value = datum.xsec.pb();
                if value > 1.0 {
                    return out_of_range(value, "must be <= 1.0");
                }
                nodes_x.push(coords[0]);
                nodes_val.push(value);
                nodes_unc.push(datum.unc);
            }
            BranchingRatioGrid::Grid1D {
                axis: axis.clone(),
                interp: raw.interp,
                nodes_x,
                nodes_val,
                nodes_unc,
            }
        };

        Ok(BranchingRatio {
            id,
            edition: self.edition.to_string(),
            source: raw.source,
            br_source_tag: raw.br_source,
            method_refs: raw.method_refs,
            symbol: raw.symbol,
            origin: raw.origin,
            value,
        })
    }

    /// Read a grid's inline points or CSV table into `(coordinates, datum)` pairs in row order.
    fn grid_points(
        &mut self,
        id: &ProcessId,
        grid: RawGrid<'_>,
    ) -> Result<Vec<(Vec<f64>, GridDatum)>> {
        let (columns, rows) = match (grid.points, grid.table) {
            (Some(points), None) => (grid.columns, points),
            (None, Some(path)) => {
                let csv_text = (self.table_resolver)(&path).ok_or_else(|| {
                    XsecError::csv(&path, format!("referenced CSV table not found for '{id}'"))
                })?;
                let parsed = parse_numeric_csv(&path, csv_text)?;
                self.tables.insert(path, csv_text);
                parsed
            }
            (Some(_), Some(_)) => {
                return Err(self.error(format!(
                    "'{id}' cannot specify both inline 'points' and external 'table'"
                )))
            }
            (None, None) => {
                return Err(self.error(format!("grid '{id}' requires either 'points' or 'table'")))
            }
        };
        let layout = self.grid_layout(id, grid.axes, &columns, grid.unc.as_ref())?;

        rows.iter()
            .enumerate()
            .map(|(row_idx, row)| {
                if row.len() != columns.len() {
                    return Err(self.error(format!(
                        "grid '{id}' row {row_idx} has {} values, expected {}",
                        row.len(),
                        columns.len()
                    )));
                }
                let value = row[layout.value];
                let xsec = CrossSection::from_unit_with_sign(value, grid.unit, grid.signed)?;
                let unc = match &grid.unc {
                    Some(spec) => layout.row_unc(row, value, spec)?,
                    None if layout.has_unc() => {
                        return Err(self.error(format!(
                            "grid '{id}' has uncertainty columns but no 'unc' specification"
                        )))
                    }
                    None => TheoryUnc::zero(),
                };
                let coords = layout.axes.iter().map(|&idx| row[idx]).collect();
                Ok((coords, GridDatum { xsec, unc }))
            })
            .collect()
    }

    /// Locate the axis, value, and uncertainty columns (`total_down`/`total_up`,
    /// `<comp>_down`/`<comp>_up`, or symmetric `<comp>`), rejecting duplicate, ambiguous,
    /// unknown, or misspelled column names.
    fn grid_layout(
        &self,
        id: &ProcessId,
        axes: &[AxisSpec],
        columns: &[String],
        unc: Option<&RawGridUncSpec>,
    ) -> Result<GridLayout> {
        let mut column_index = BTreeMap::new();
        for (idx, name) in columns.iter().enumerate() {
            if column_index.insert(name.as_str(), idx).is_some() {
                return Err(self.error(format!("grid '{id}' has more than one column '{name}'")));
            }
        }
        let axis_columns = axes
            .iter()
            .map(|axis| {
                column_index.get(&*axis.name).copied().ok_or_else(|| {
                    self.error(format!(
                        "grid '{id}' missing column for axis '{}'",
                        axis.name
                    ))
                })
            })
            .collect::<Result<_>>()?;
        let values: Vec<usize> = VALUE_COLUMNS
            .iter()
            .filter_map(|name| column_index.get(name).copied())
            .collect();
        let [value] = values[..] else {
            let problem = if values.is_empty() {
                "missing"
            } else {
                "has more than one"
            };
            return Err(self.error(format!(
                "grid '{id}' {problem} 'xsec' / 'br' / 'value' column"
            )));
        };
        let mut layout = GridLayout {
            axes: axis_columns,
            value,
            total: None,
            components: BTreeMap::new(),
        };

        let is_component = |stem: &str| {
            KNOWN_GRID_UNC_COMPONENTS.contains(&stem)
                || unc.is_some_and(|spec| spec.correlations.contains_key(stem))
        };
        for (&name, &idx) in &column_index {
            if VALUE_COLUMNS.contains(&name) || axes.iter().any(|axis| axis.name == name) {
                continue;
            }
            let (stem, partner) = if let Some(stem) = name.strip_suffix("_down") {
                (stem, Some(format!("{stem}_up")))
            } else if let Some(stem) = name.strip_suffix("_up") {
                (stem, Some(format!("{stem}_down")))
            } else {
                (name, None)
            };
            let Some(partner) = partner else {
                if !is_component(name) {
                    return Err(self.error(format!(
                        "grid '{id}' has unrecognized column '{name}' (not an axis, value, or recognized uncertainty component)"
                    )));
                }
                layout.add_unc(stem, (idx, idx));
                continue;
            };
            if !is_component(stem) {
                return Err(self.error(format!(
                    "grid '{id}' has unrecognized uncertainty column '{name}' (unknown component '{stem}')"
                )));
            }
            let &partner_idx = column_index.get(&*partner).ok_or_else(|| {
                self.error(format!("column '{name}' requires matching '{partner}'"))
            })?;
            if name.ends_with("_down") {
                layout.add_unc(stem, (idx, partner_idx));
            }
        }
        Ok(layout)
    }
}

/// Column indices of a grid table; uncertainty columns are `(down, up)` pairs.
struct GridLayout {
    axes: Vec<usize>,
    value: usize,
    total: Option<(usize, usize)>,
    components: BTreeMap<String, (usize, usize)>,
}

impl GridLayout {
    fn add_unc(&mut self, stem: &str, columns: (usize, usize)) {
        if stem == "total" {
            self.total = Some(columns);
        } else {
            self.components.insert(stem.to_string(), columns);
        }
    }

    fn has_unc(&self) -> bool {
        self.total.is_some() || !self.components.is_empty()
    }

    fn row_unc(&self, row: &[f64], central: f64, spec: &RawGridUncSpec) -> Result<TheoryUnc> {
        let relative = |(down, up): (usize, usize)| {
            let kind = spec.kind;
            kind.to_asym_rel(row[down], row[up], central)
        };
        let given_total = self.total.map(relative).transpose()?;
        let components = self
            .components
            .iter()
            .map(|(name, &columns)| {
                let rel = relative(columns)?;
                let tag = spec.correlations.get(name).cloned();
                Ok((name.clone(), UncComponent::new(rel.down, rel.up, tag)?))
            })
            .collect::<Result<_>>()?;
        TheoryUnc::new(spec.total_rule, given_total, components)
    }
}

fn parse_numeric_csv(table_name: &str, text: &str) -> Result<(Vec<String>, Vec<Vec<f64>>)> {
    let error = |reason: String| XsecError::csv(table_name, reason);
    let is_comment = |line: &str| line.trim_start().starts_with('#');

    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| error("empty CSV file".to_string()))?;
    if is_comment(header) {
        return Err(error(
            "CSV tables must not contain '#' comment lines".to_string(),
        ));
    }
    let columns: Vec<String> = header.split(',').map(|s| s.trim().to_string()).collect();
    let rows = lines
        .zip(1..)
        .map(|(line, row): (&str, usize)| {
            if is_comment(line) {
                return Err(error(format!(
                    "comment line '#' forbidden at data row {row}"
                )));
            }
            let values: Vec<f64> = line
                .split(',')
                .map(|cell| {
                    cell.trim()
                        .parse()
                        .map_err(|_| error(format!("non-numeric cell '{cell}' at row {row}")))
                })
                .collect::<Result<_>>()?;
            if values.len() != columns.len() {
                return Err(error(format!(
                    "row {row} has {} columns, header has {}",
                    values.len(),
                    columns.len()
                )));
            }
            Ok(values)
        })
        .collect::<Result<_>>()?;
    Ok((columns, rows))
}
