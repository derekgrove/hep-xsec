use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use hep_xsec::{
    Derivation, DerivedOp, EntryOrigin, Pack, PackRegistry, ProcessGrid, SourceKind, SqrtSGeV,
    SupersessionScope, TheoryUnc, TotalRule,
};
use serde::Deserialize;

/// Maximum allowed uncompressed byte footprint for `crates/hep-xsec-data/{packs,provenance}`.
pub const MAX_DATA_BYTES: u64 = 1_500_000;

/// Open Creative Commons licenses allowed for purely CC-licensed packs.
const OPEN_CC_LICENSES: &[&str] = &["CC-BY-4.0", "CC0-1.0"];

/// Permitted top-level SPDX license identifiers for bundled physics data packs.
/// Packs combining CC-BY-4.0 publications with CERN TWiki tables must use an honest
/// `LicenseRef-*-Mixed` identifier rather than falsely asserting `CC-BY-4.0`.
const ALLOWED_PACK_LICENSES: &[&str] = &[
    "CC-BY-4.0",
    "CC0-1.0",
    "LicenseRef-LHCTopWG-Mixed",
    "LicenseRef-LHCHWG-Mixed",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenValuesFile {
    #[serde(default)]
    pub golden: Vec<GoldenProcessRow>,
    #[serde(default)]
    pub golden_param: Vec<GoldenParamRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenProcessRow {
    pub pack: String,
    pub edition: String,
    pub process: String,
    pub sqrt_s_tev: f64,
    #[serde(default)]
    pub m_h: Option<f64>,
    pub unit: String,
    pub printed: f64,
    #[serde(default)]
    pub printed_native: Option<f64>,
    #[serde(default)]
    pub native_unit: Option<String>,
    #[serde(default)]
    pub printed_unc_down: Option<f64>,
    #[serde(default)]
    pub printed_unc_up: Option<f64>,
    #[serde(default)]
    pub derived_total_unc_down: Option<f64>,
    #[serde(default)]
    pub derived_total_unc_up: Option<f64>,
    #[serde(default)]
    pub printed_components: BTreeMap<String, [f64; 2]>,
    pub unc_unit: String,
    pub source_ref: String,
    #[serde(default)]
    pub doi: Option<String>,
    #[serde(default)]
    pub arxiv: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    pub table_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenParamRow {
    pub pack: String,
    pub edition: String,
    pub process: String,
    pub sqrt_s_tev: f64,
    pub params: BTreeMap<String, f64>,
    pub unit: String,
    pub printed: f64,
    #[serde(default)]
    pub printed_native: Option<f64>,
    #[serde(default)]
    pub native_unit: Option<String>,
    pub printed_unc_down: f64,
    pub printed_unc_up: f64,
    pub unc_unit: String,
    pub source_ref: String,
    #[serde(default)]
    pub doi: Option<String>,
    #[serde(default)]
    pub arxiv: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    pub table_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenBrFile {
    #[serde(default)]
    pub golden_br: Vec<GoldenBrRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenBrRow {
    pub pack: String,
    pub edition: String,
    pub br: String,
    #[serde(default)]
    pub m_h: Option<f64>,
    pub printed: f64,
    pub printed_unc_down: f64,
    pub printed_unc_up: f64,
    pub unc_unit: String,
    #[serde(default)]
    pub derived: bool,
    pub source_ref: String,
    #[serde(default)]
    pub doi: Option<String>,
    #[serde(default)]
    pub arxiv: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    pub table_ref: String,
}

#[derive(Debug)]
pub struct PackStats {
    pub id: String,
    pub edition: String,
    pub license: String,
    pub superseded_by: Option<String>,
    pub pack: Pack,
    pub csv_count: usize,
    pub pack_bytes: u64,
}

#[derive(Debug)]
pub struct VerificationSummary {
    pub packs: Vec<PackStats>,
    pub golden_process_count: usize,
    pub golden_param_count: usize,
    pub golden_br_count: usize,
    pub packs_bytes: u64,
    pub provenance_bytes: u64,
    pub total_data_bytes: u64,
    pub process_table_refs: BTreeMap<(String, String, String, u32), String>,
    pub br_table_refs: BTreeMap<(String, String, String), String>,
}

/// Resolve repository root from `CARGO_MANIFEST_DIR` (`<repo>/xtask`).
pub fn repo_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate repository root above xtask/".into())
}

pub fn run_verification() -> Result<VerificationSummary, Box<dyn Error>> {
    let root = repo_root()?;
    let data_dir = root.join("crates/hep-xsec-data");
    let packs_dir = data_dir.join("packs");
    let prov_dir = data_dir.join("provenance");

    let mut registry = PackRegistry::new();
    let mut pack_stats = Vec::with_capacity(hep_xsec_data::ALL_PACKS.len());

    // Expected coverage sets from bundled packs.
    let mut expected_processes: BTreeSet<(String, String, String, u32)> = BTreeSet::new();
    let mut expected_brs: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut wired_csv_paths: BTreeSet<PathBuf> = BTreeSet::new();

    for bp in hep_xsec_data::ALL_PACKS {
        if !ALLOWED_PACK_LICENSES.contains(&bp.license) {
            return Err(format!(
                "bundled pack {}@{} declares disallowed license '{}' (allowed: {:?})",
                bp.id, bp.edition, bp.license, ALLOWED_PACK_LICENSES
            )
            .into());
        }

        let mut pack = Pack::from_toml_str(bp.content, |name| {
            bp.tables.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        })?;

        if pack.id != bp.id || pack.edition != bp.edition {
            return Err(format!(
                "BundledPack metadata mismatch: struct={}@{}, toml={}@{}",
                bp.id, bp.edition, pack.id, pack.edition
            )
            .into());
        }
        if pack.license != bp.license || !ALLOWED_PACK_LICENSES.contains(&pack.license.as_str()) {
            return Err(format!(
                "pack {}@{} license mismatch or disallowed SPDX '{}'",
                pack.id, pack.edition, pack.license
            )
            .into());
        }
        if pack.superseded_by.is_some() {
            return Err(format!(
                "immutable pack.toml for {}@{} must not hardcode superseded_by (set it on BundledPack metadata in hep-xsec-data/src/lib.rs instead)",
                pack.id, pack.edition
            )
            .into());
        }
        if let Some(sup) = bp.superseded_by {
            pack.superseded_by = Some(sup.to_string());
            pack.supersession_scope = match bp.supersession_scope {
                hep_xsec_data::SupersessionScope::All => SupersessionScope::All,
                hep_xsec_data::SupersessionScope::ProcessesOnly => SupersessionScope::ProcessesOnly,
                hep_xsec_data::SupersessionScope::BranchingRatiosOnly => {
                    SupersessionScope::BranchingRatiosOnly
                }
                _ => SupersessionScope::All,
            };
        }

        // Validate every [[source]] entry: kind, license, identifiers, and LaTeX-clean BibTeX.
        if pack.sources.is_empty() {
            return Err(format!(
                "pack {}@{} has no [[source]] entries",
                pack.id, pack.edition
            )
            .into());
        }
        for (key, src) in &pack.sources {
            let kind = src.kind.ok_or_else(|| {
                format!(
                    "pack {}@{} source '{}' must declare explicit kind",
                    pack.id, pack.edition, key
                )
            })?;
            let src_license = src
                .license
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!(
                        "pack {}@{} source '{}' must declare explicit license",
                        pack.id, pack.edition, key
                    )
                })?;
            let _ = src_license;

            let has_doi = src.doi.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_arxiv = src.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_url = src.url.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_accessed = src
                .accessed
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

            match kind {
                SourceKind::Paper => {
                    if !has_doi && !has_arxiv {
                        return Err(format!(
                            "pack {}@{} paper source '{}' must declare a non-empty doi or arxiv identifier",
                            pack.id, pack.edition, key
                        )
                        .into());
                    }
                }
                SourceKind::Report => {
                    if !has_doi && !has_arxiv && !has_url {
                        return Err(format!(
                            "pack {}@{} report source '{}' must declare a non-empty doi, arxiv, or url",
                            pack.id, pack.edition, key
                        )
                        .into());
                    }
                }
                SourceKind::Twiki => {
                    if !has_url || !has_accessed {
                        return Err(format!(
                            "pack {}@{} twiki source '{}' must declare non-empty url and accessed date",
                            pack.id, pack.edition, key
                        )
                        .into());
                    }
                }
                _ => {
                    if !has_doi && !has_arxiv && !has_url {
                        return Err(format!(
                            "pack {}@{} source '{}' must declare a non-empty doi, arxiv, or url",
                            pack.id, pack.edition, key
                        )
                        .into());
                    }
                }
            }

            let bibtex = src.bibtex.as_deref().ok_or_else(|| {
                format!(
                    "pack {}@{} source '{}' is missing bibtex",
                    pack.id, pack.edition, key
                )
            })?;
            validate_bibtex(key, bibtex, kind).map_err(|reason| {
                format!(
                    "pack {}@{} source '{}' has invalid bibtex: {reason}",
                    pack.id, pack.edition, key
                )
            })?;
        }

        let pack_claims_open_cc = OPEN_CC_LICENSES.contains(&pack.license.as_str());

        // Validate every [[process]] entry has explicit theory inputs, origin, symbol, and honest license.
        for proc in &pack.processes {
            let has_pdf = proc
                .inputs
                .pdf
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let has_mtop = proc.inputs.m_top.is_some_and(|m| m.is_finite() && m > 0.0);
            if !has_pdf || !has_mtop {
                return Err(format!(
                    "process {}@{} ({} TeV) must declare explicit inputs.pdf and inputs.m_top",
                    proc.id,
                    pack.edition,
                    proc.sqrt_s.tev()
                )
                .into());
            }
            if proc.symbol.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return Err(format!(
                    "process {}@{} ({} TeV) must declare a non-empty LaTeX symbol",
                    proc.id,
                    pack.edition,
                    proc.sqrt_s.tev()
                )
                .into());
            }
            validate_entry_origin(
                &format!("{}@{} ({} TeV)", proc.id, pack.edition, proc.sqrt_s.tev()),
                proc.origin.as_ref(),
            )?;

            if pack_claims_open_cc {
                let src = &pack.sources[&proc.source];
                let src_lic = src.license.as_deref().unwrap_or("");
                if !OPEN_CC_LICENSES.contains(&src_lic) {
                    return Err(format!(
                        "pack {}@{} claims '{}' but process '{}' cites primary source '{}' with license '{}'",
                        pack.id, pack.edition, pack.license, proc.id, proc.source, src_lic
                    )
                    .into());
                }
            }

            let cov_key = (
                pack.id.clone(),
                pack.edition.clone(),
                proc.id.to_string(),
                proc.sqrt_s.gev(),
            );
            if !expected_processes.insert(cov_key.clone()) {
                return Err(format!(
                    "duplicate process entry {:?} in pack {}@{}",
                    cov_key, pack.id, pack.edition
                )
                .into());
            }
        }

        // Validate every [[br]] entry has origin, symbol, honest license, and record 1-to-1 coverage.
        for br in &pack.branching_ratios {
            if br.symbol.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return Err(format!(
                    "br {}@{} must declare a non-empty LaTeX symbol",
                    br.id, pack.edition
                )
                .into());
            }
            validate_entry_origin(&format!("{}@{}", br.id, pack.edition), br.origin.as_ref())?;

            if pack_claims_open_cc {
                let src = &pack.sources[&br.source];
                let src_lic = src.license.as_deref().unwrap_or("");
                if !OPEN_CC_LICENSES.contains(&src_lic) {
                    return Err(format!(
                        "pack {}@{} claims '{}' but br '{}' cites primary source '{}' with license '{}'",
                        pack.id, pack.edition, pack.license, br.id, br.source, src_lic
                    )
                    .into());
                }
            }

            let cov_key = (pack.id.clone(), pack.edition.clone(), br.id.to_string());
            if !expected_brs.insert(cov_key.clone()) {
                return Err(format!(
                    "duplicate br entry {:?} in pack {}@{}",
                    cov_key, pack.id, pack.edition
                )
                .into());
            }
        }

        // Track on-disk pack footprint and wired CSV tables.
        let this_pack_dir = packs_dir.join(&pack.id).join(&pack.edition);
        for (rel_table, _) in bp.tables {
            let full = this_pack_dir.join(rel_table);
            if !full.is_file() {
                return Err(format!(
                    "wired table '{}' missing on disk at {}",
                    rel_table,
                    full.display()
                )
                .into());
            }
            wired_csv_paths.insert(fs::canonicalize(&full)?);
        }
        let pack_bytes = dir_bytes_recursive(&this_pack_dir)?;

        registry.mount(pack.clone())?;
        pack_stats.push(PackStats {
            id: pack.id.clone(),
            edition: pack.edition.clone(),
            license: pack.license.clone(),
            superseded_by: pack.superseded_by.clone(),
            pack,
            csv_count: bp.tables.len(),
            pack_bytes,
        });
    }

    // Verify alias uniqueness across the entire bundled registry.
    registry.check_alias_uniqueness()?;

    // Recompute EVERY `EntryOrigin::Derived` entry from its declared inputs + op and fail on any drift.
    verify_all_derived_entries(&registry)?;

    // Verify every CSV file on disk under packs/ is wired into BundledPack.tables.
    for path in collect_files_recursive(&packs_dir)? {
        if path.extension().and_then(|e| e.to_str()) == Some("csv") {
            let canon = fs::canonicalize(&path)?;
            if !wired_csv_paths.contains(&canon) {
                return Err(format!(
                    "orphaned CSV table not wired in hep-xsec-data/src/lib.rs: {}",
                    path.display()
                )
                .into());
            }
        }
    }

    // Verify provenance ledgers: golden_values.toml & golden_br.toml.
    let gv_text = fs::read_to_string(prov_dir.join("golden_values.toml"))?;
    let gv: GoldenValuesFile = toml::from_str(&gv_text)?;
    let gb_text = fs::read_to_string(prov_dir.join("golden_br.toml"))?;
    let gb: GoldenBrFile = toml::from_str(&gb_text)?;

    let mut covered_processes: BTreeSet<(String, String, String, u32)> = BTreeSet::new();
    let mut covered_r5_nodes: BTreeSet<(String, String, String, u32, u64)> = BTreeSet::new();
    let mut process_table_refs: BTreeMap<(String, String, String, u32), String> = BTreeMap::new();

    for row in &gv.golden {
        if row.unit != "pb" {
            return Err(format!(
                "golden process entry {}@{} must store 'printed' in unit='pb' (got '{}')",
                row.process, row.edition, row.unit
            )
            .into());
        }
        let label = format!("{}@{}", row.process, row.edition);
        validate_provenance_meta(
            &label,
            &row.source_ref,
            &row.table_ref,
            row.doi.as_deref(),
            row.arxiv.as_deref(),
            row.url.as_deref(),
        )?;
        let sqrt_s = SqrtSGeV::from_tev(row.sqrt_s_tev)?;
        let mut params = BTreeMap::new();
        if let Some(mh) = row.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let pinned_query = pin_edition_ref(&row.pack, &row.edition, &row.process)?;
        let out = registry.lookup(&pinned_query, sqrt_s, &params)?;
        if out.pack.id != row.pack || out.pack.edition != row.edition {
            return Err(format!(
                "golden entry {}@{} resolved to {}@{} instead",
                row.process, row.edition, out.pack.id, out.pack.edition
            )
            .into());
        }
        if out.eval.xsec.pb().to_bits() != row.printed.to_bits() {
            return Err(format!(
                "golden printed-digit mismatch for {}@{} (sqrt_s={} TeV, m_h={:?}): pack={} pb, golden={} pb",
                row.process,
                row.edition,
                row.sqrt_s_tev,
                row.m_h,
                out.eval.xsec.pb(),
                row.printed
            )
            .into());
        }
        if !out.eval.exact_node {
            return Err(format!(
                "golden entry {}@{} (sqrt_s={} TeV, m_h={:?}) did not hit an exact tabulated node",
                row.process, row.edition, row.sqrt_s_tev, row.m_h
            )
            .into());
        }
        if let (Some(native_val), Some(native_unit)) =
            (row.printed_native, row.native_unit.as_deref())
        {
            verify_native_conversion(&label, native_val, native_unit, row.printed)?;
        }
        let unc_label = format!("{label} (sqrt_s={} TeV, m_h={:?})", row.sqrt_s_tev, row.m_h);
        let (exp_dn, exp_up) = resolve_golden_total_unc(&unc_label, row, &out.eval.unc)?;
        verify_golden_unc(
            &unc_label,
            out.eval.xsec.pb(),
            &out.eval.unc,
            exp_dn,
            exp_up,
            &row.unc_unit,
        )?;
        if !row.printed_components.is_empty() || row.edition == "r5-2026" {
            verify_golden_components(
                &unc_label,
                out.eval.xsec.pb(),
                &out.eval.unc,
                &row.printed_components,
                &row.unc_unit,
            )?;
        }
        if row.pack == "lhc-higgs-wg" && row.edition == "r5-2026" {
            let mh = row
                .m_h
                .ok_or_else(|| format!("r5-2026 golden row '{unc_label}' must specify m_h"))?;
            covered_r5_nodes.insert((
                row.pack.clone(),
                row.edition.clone(),
                row.process.clone(),
                sqrt_s.gev(),
                mh.to_bits(),
            ));
        }
        let cov_key = (
            row.pack.clone(),
            row.edition.clone(),
            row.process.clone(),
            sqrt_s.gev(),
        );
        covered_processes.insert(cov_key.clone());
        process_table_refs
            .entry(cov_key)
            .or_insert_with(|| row.table_ref.clone());
    }

    for row in &gv.golden_param {
        if row.unit != "pb" {
            return Err(format!(
                "golden_param entry {}@{} must store 'printed' in unit='pb' (got '{}')",
                row.process, row.edition, row.unit
            )
            .into());
        }
        let label = format!("{}@{}", row.process, row.edition);
        validate_provenance_meta(
            &label,
            &row.source_ref,
            &row.table_ref,
            row.doi.as_deref(),
            row.arxiv.as_deref(),
            row.url.as_deref(),
        )?;
        let sqrt_s = SqrtSGeV::from_tev(row.sqrt_s_tev)?;
        let pinned_query = pin_edition_ref(&row.pack, &row.edition, &row.process)?;
        let out = registry.lookup(&pinned_query, sqrt_s, &row.params)?;
        if out.pack.id != row.pack || out.pack.edition != row.edition {
            return Err(format!(
                "golden_param entry {}@{} resolved to {}@{} instead",
                row.process, row.edition, out.pack.id, out.pack.edition
            )
            .into());
        }
        if out.eval.xsec.pb().to_bits() != row.printed.to_bits() {
            return Err(format!(
                "golden_param printed-digit mismatch for {}@{} (sqrt_s={} TeV, params={:?}): pack={} pb, golden={} pb",
                row.process,
                row.edition,
                row.sqrt_s_tev,
                row.params,
                out.eval.xsec.pb(),
                row.printed
            )
            .into());
        }
        if !out.eval.exact_node {
            return Err(format!(
                "golden_param entry {}@{} (params={:?}) did not hit an exact tabulated node",
                row.process, row.edition, row.params
            )
            .into());
        }
        if let (Some(native_val), Some(native_unit)) =
            (row.printed_native, row.native_unit.as_deref())
        {
            verify_native_conversion(&label, native_val, native_unit, row.printed)?;
        }
        verify_golden_unc(
            &format!(
                "{label} (sqrt_s={} TeV, params={:?})",
                row.sqrt_s_tev, row.params
            ),
            out.eval.xsec.pb(),
            &out.eval.unc,
            row.printed_unc_down,
            row.printed_unc_up,
            &row.unc_unit,
        )?;
        let cov_key = (
            row.pack.clone(),
            row.edition.clone(),
            row.process.clone(),
            sqrt_s.gev(),
        );
        covered_processes.insert(cov_key.clone());
        process_table_refs
            .entry(cov_key)
            .or_insert_with(|| row.table_ref.clone());
    }

    // Check 1-to-1 process coverage.
    let missing_procs: Vec<_> = expected_processes.difference(&covered_processes).collect();
    if !missing_procs.is_empty() {
        return Err(format!(
            "bundled processes missing from provenance/golden_values.toml: {:?}",
            missing_procs
        )
        .into());
    }
    let extra_procs: Vec<_> = covered_processes.difference(&expected_processes).collect();
    if !extra_procs.is_empty() {
        return Err(format!(
            "orphan process entries in provenance/golden_values.toml: {:?}",
            extra_procs
        )
        .into());
    }

    // Check 100% node-level coverage for every tabulated node in lhc-higgs-wg@r5-2026 (all 420 nodes).
    let mut expected_r5_nodes: BTreeSet<(String, String, String, u32, u64)> = BTreeSet::new();
    if let Some(r5_pack) = registry.get_pack("lhc-higgs-wg", "r5-2026") {
        for proc in &r5_pack.processes {
            if let ProcessGrid::Grid1D(g) = &proc.grid {
                for &x in g.nodes_x() {
                    expected_r5_nodes.insert((
                        r5_pack.id.clone(),
                        r5_pack.edition.clone(),
                        proc.id.to_string(),
                        proc.sqrt_s.gev(),
                        x.to_bits(),
                    ));
                }
            }
        }
    }
    let missing_r5_nodes: Vec<_> = expected_r5_nodes.difference(&covered_r5_nodes).collect();
    if !missing_r5_nodes.is_empty() {
        return Err(format!(
            "lhc-higgs-wg@r5-2026 has {} uncovered tabulated node(s) missing from provenance/golden_values.toml (first: {:?})",
            missing_r5_nodes.len(),
            missing_r5_nodes[0]
        )
        .into());
    }

    let mut covered_brs: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut br_table_refs: BTreeMap<(String, String, String), String> = BTreeMap::new();

    for row in &gb.golden_br {
        let label = format!("{}@{}", row.br, row.edition);
        validate_provenance_meta(
            &label,
            &row.source_ref,
            &row.table_ref,
            row.doi.as_deref(),
            row.arxiv.as_deref(),
            row.url.as_deref(),
        )?;
        let pinned_br = pin_edition_ref(&row.pack, &row.edition, &row.br)?;
        let (pack, br) = registry.resolve_br(&pinned_br)?;
        if pack.id != row.pack || pack.edition != row.edition {
            return Err(format!(
                "golden_br entry {}@{} resolved to {}@{} instead",
                row.br, row.edition, pack.id, pack.edition
            )
            .into());
        }
        let is_derived = matches!(br.origin, Some(EntryOrigin::Derived { .. }));
        if row.derived != is_derived {
            return Err(format!(
                "golden_br entry '{label}' has derived={} but pack origin derived={is_derived}",
                row.derived
            )
            .into());
        }
        if row.derived && row.table_ref.to_ascii_lowercase().contains("as printed") {
            return Err(format!(
                "derived golden_br entry '{label}' must not claim 'as printed' in table_ref"
            )
            .into());
        }
        let mut params = BTreeMap::new();
        if let Some(mh) = row.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let (val, unc) = br.evaluate(&params)?;
        if val.to_bits() != row.printed.to_bits() {
            return Err(format!(
                "golden_br printed-digit mismatch for {}@{} (m_h={:?}): pack={}, golden={}",
                row.br, row.edition, row.m_h, val, row.printed
            )
            .into());
        }
        verify_golden_unc(
            &format!("{label} (m_h={:?})", row.m_h),
            val,
            &unc,
            row.printed_unc_down,
            row.printed_unc_up,
            &row.unc_unit,
        )?;
        let cov_key = (row.pack.clone(), row.edition.clone(), row.br.clone());
        covered_brs.insert(cov_key.clone());
        br_table_refs
            .entry(cov_key)
            .or_insert_with(|| row.table_ref.clone());
    }

    // Check 1-to-1 BR coverage.
    let missing_brs: Vec<_> = expected_brs.difference(&covered_brs).collect();
    if !missing_brs.is_empty() {
        return Err(format!(
            "bundled BRs missing from provenance/golden_br.toml: {:?}",
            missing_brs
        )
        .into());
    }
    let extra_brs: Vec<_> = covered_brs.difference(&expected_brs).collect();
    if !extra_brs.is_empty() {
        return Err(format!(
            "orphan BR entries in provenance/golden_br.toml: {:?}",
            extra_brs
        )
        .into());
    }

    // Enforce uncompressed footprint budget < 1.5 MB.
    let packs_bytes = dir_bytes_recursive(&packs_dir)?;
    let provenance_bytes = dir_bytes_recursive(&prov_dir)?;
    let total_data_bytes = packs_bytes + provenance_bytes;
    if total_data_bytes >= MAX_DATA_BYTES {
        return Err(format!(
            "uncompressed data footprint {total_data_bytes} bytes exceeds limit {MAX_DATA_BYTES} bytes"
        )
        .into());
    }

    Ok(VerificationSummary {
        packs: pack_stats,
        golden_process_count: gv.golden.len(),
        golden_param_count: gv.golden_param.len(),
        golden_br_count: gb.golden_br.len(),
        packs_bytes,
        provenance_bytes,
        total_data_bytes,
        process_table_refs,
        br_table_refs,
    })
}

fn pin_edition_ref(pack: &str, edition: &str, reference: &str) -> Result<String, Box<dyn Error>> {
    if reference.contains('@') {
        return Ok(reference.to_string());
    }
    let Some((ref_pack, slug)) = reference.split_once(':') else {
        return Err(
            format!("golden reference '{reference}' must be in '<pack>:<slug>' format").into(),
        );
    };
    if ref_pack != pack {
        return Err(format!("golden reference '{reference}' does not match pack '{pack}'").into());
    }
    Ok(format!("{pack}@{edition}:{slug}"))
}

fn validate_entry_origin(label: &str, origin: Option<&EntryOrigin>) -> Result<(), Box<dyn Error>> {
    let Some(orig) = origin else {
        return Err(
            format!("entry '{label}' is missing required [origin] provenance block").into(),
        );
    };
    match orig {
        EntryOrigin::Transcribed {
            locator, printed, ..
        } => {
            if locator.trim().is_empty() {
                return Err(format!("transcribed entry '{label}' has empty origin.locator").into());
            }
            if printed.trim().is_empty() {
                return Err(format!("transcribed entry '{label}' has empty origin.printed").into());
            }
        }
        EntryOrigin::Derived { inputs, .. } => {
            if inputs.is_empty() {
                return Err(format!("derived entry '{label}' must declare origin.inputs").into());
            }
        }
        EntryOrigin::Imported {
            file,
            sha256,
            location,
            importer,
            ..
        } => {
            if file.trim().is_empty()
                || sha256.trim().is_empty()
                || location.trim().is_empty()
                || importer.trim().is_empty()
            {
                return Err(
                    format!("imported entry '{label}' has incomplete origin metadata").into(),
                );
            }
        }
        _ => {}
    }
    Ok(())
}

fn verify_all_derived_entries(registry: &PackRegistry) -> Result<(), Box<dyn Error>> {
    for pack in registry.mounted_packs() {
        for br in &pack.branching_ratios {
            let Some(EntryOrigin::Derived {
                op, factor, inputs, ..
            }) = br.origin.as_ref()
            else {
                continue;
            };
            let pinned_ref = format!("{}@{}:{}", pack.id, pack.edition, br.id.slug);
            let params = BTreeMap::new();
            let (stored_val, _) = br.evaluate(&params)?;

            // Independently resolve each declared input and recompute according to `op` & `factor`.
            let mut input_vals = Vec::with_capacity(inputs.len());
            for inp in inputs {
                let (_, inp_br) = registry.resolve_br(inp)?;
                let (v, _) = inp_br.evaluate(&params)?;
                input_vals.push(v);
            }
            let recomputed = eval_derived_op(*op, *factor, &input_vals, &pinned_ref)?;
            let rel_diff = (recomputed - stored_val).abs() / stored_val.abs().max(1e-30);
            if rel_diff > 1e-12 {
                return Err(format!(
                    "derived BR '{pinned_ref}' disagrees with recomputed inputs: stored={stored_val}, recomputed={recomputed}"
                )
                .into());
            }

            // Also verify `registry.explain_br()` expands the derivation tree completely.
            let report = registry.explain_br(&pinned_ref, &params)?;
            match &report.derivation {
                Derivation::Derived {
                    inputs: expanded, ..
                } if expanded.len() == inputs.len() => {
                    report.derivation.recompute_value()?;
                }
                other => {
                    return Err(format!(
                        "derived BR '{pinned_ref}' failed to expand into {} inputs in explain_br (got {other:?})",
                        inputs.len()
                    )
                    .into());
                }
            }
        }

        for proc in &pack.processes {
            let Some(EntryOrigin::Derived {
                op, factor, inputs, ..
            }) = proc.origin.as_ref()
            else {
                continue;
            };
            let pinned_ref = format!("{}@{}:{}", pack.id, pack.edition, proc.id.slug);
            let params = BTreeMap::new();
            let eval = proc.evaluate(&params)?;
            let mut input_vals = Vec::with_capacity(inputs.len());
            for inp in inputs {
                let out = registry.lookup(inp, proc.sqrt_s, &params)?;
                input_vals.push(out.eval.xsec.pb());
            }
            let recomputed = eval_derived_op(*op, *factor, &input_vals, &pinned_ref)?;
            let stored = eval.xsec.pb();
            let rel_diff = (recomputed - stored).abs() / stored.abs().max(1e-30);
            if rel_diff > 1e-12 {
                return Err(format!(
                    "derived process '{pinned_ref}' disagrees with recomputed inputs: stored={stored}, recomputed={recomputed}"
                )
                .into());
            }
        }
    }
    Ok(())
}

fn eval_derived_op(
    op: DerivedOp,
    factor: Option<f64>,
    vals: &[f64],
    label: &str,
) -> Result<f64, Box<dyn Error>> {
    if vals.is_empty() {
        return Err(format!("derived entry '{label}' has no inputs").into());
    }
    let out = match op {
        DerivedOp::Sum => vals.iter().copied().sum(),
        DerivedOp::Product => vals.iter().copied().product(),
        DerivedOp::Scale => {
            let fac = factor.ok_or_else(|| {
                format!("derived entry '{label}' with op=scale requires explicit factor")
            })?;
            vals.iter().copied().product::<f64>() * fac
        }
        DerivedOp::OneMinus => 1.0 - vals.iter().copied().sum::<f64>(),
        DerivedOp::Ratio => {
            if vals.len() != 2 || vals[1] == 0.0 {
                return Err(
                    format!("derived entry '{label}' with op=ratio requires 2 inputs").into(),
                );
            }
            vals[0] / vals[1]
        }
        DerivedOp::LinearPlusQuadrature => {
            let quad: f64 = vals[1..].iter().map(|v| v * v).sum();
            vals[0] + quad.sqrt()
        }
        _ => return Err(format!("unsupported derived op on '{label}'").into()),
    };
    Ok(out)
}

fn resolve_golden_total_unc(
    label: &str,
    row: &GoldenProcessRow,
    unc: &TheoryUnc,
) -> Result<(f64, f64), Box<dyn Error>> {
    let printed_pair = match (row.printed_unc_down, row.printed_unc_up) {
        (Some(d), Some(u)) => Some((d, u)),
        (None, None) => None,
        _ => {
            return Err(format!(
                "golden entry '{label}' must set both printed_unc_down and printed_unc_up together"
            )
            .into());
        }
    };
    let derived_pair = match (row.derived_total_unc_down, row.derived_total_unc_up) {
        (Some(d), Some(u)) => Some((d, u)),
        (None, None) => None,
        _ => {
            return Err(format!(
                "golden entry '{label}' must set both derived_total_unc_down and derived_total_unc_up together"
            )
            .into());
        }
    };
    if printed_pair.is_some() && derived_pair.is_some() {
        return Err(format!(
            "golden entry '{label}' cannot set both printed_unc_* and derived_total_unc_*"
        )
        .into());
    }
    if row.edition == "r5-2026" {
        if unc.total_rule == TotalRule::Given && printed_pair.is_none() {
            return Err(format!(
                "r5-2026 total_rule=given entry '{label}' must use printed_unc_down/printed_unc_up"
            )
            .into());
        }
        if unc.total_rule != TotalRule::Given && derived_pair.is_none() {
            return Err(format!(
                "r5-2026 quadrature entry '{label}' must store quadrature total under derived_total_unc_down/derived_total_unc_up (not printed_unc_*)"
            )
            .into());
        }
    }
    printed_pair
        .or(derived_pair)
        .ok_or_else(|| {
            format!(
                "golden entry '{label}' must specify either printed_unc_down/up or derived_total_unc_down/up"
            )
            .into()
        })
}

fn verify_golden_components(
    label: &str,
    central: f64,
    unc: &TheoryUnc,
    expected: &BTreeMap<String, [f64; 2]>,
    unc_unit: &str,
) -> Result<(), Box<dyn Error>> {
    if expected.len() != unc.components.len() {
        return Err(format!(
            "golden entry '{label}' printed_components count ({}) disagrees with pack components ({})",
            expected.len(),
            unc.components.len()
        )
        .into());
    }
    for (cname, &[exp_dn, exp_up]) in expected {
        let comp = unc.components.get(cname).ok_or_else(|| {
            format!(
                "golden entry '{label}' printed_components references missing component '{cname}'"
            )
        })?;
        let (act_dn, act_up) = match unc_unit {
            "abs" | "pb" => (central * comp.down, central * comp.up),
            "rel_percent" => (comp.down * 100.0, comp.up * 100.0),
            "rel" => (comp.down, comp.up),
            other => {
                return Err(
                    format!("golden entry '{label}' has unknown unc_unit '{other}'").into(),
                );
            }
        };
        if (act_dn - exp_dn).abs() > 1e-12 || (act_up - exp_up).abs() > 1e-12 {
            return Err(format!(
                "golden component '{cname}' mismatch for '{label}': pack=(-{act_dn:.6}, +{act_up:.6}) vs printed=(-{exp_dn}, +{exp_up})"
            )
            .into());
        }
    }
    Ok(())
}

fn verify_golden_unc(
    label: &str,
    central: f64,
    unc: &TheoryUnc,
    expected_down: f64,
    expected_up: f64,
    unc_unit: &str,
) -> Result<(), Box<dyn Error>> {
    if !expected_down.is_finite()
        || !expected_up.is_finite()
        || expected_down < 0.0
        || expected_up < 0.0
    {
        return Err(format!(
            "golden entry '{label}' has invalid printed_unc_down/up ({expected_down}/{expected_up})"
        )
        .into());
    }
    let tot = unc.total()?;
    let (actual_down, actual_up) = match unc_unit {
        "abs" | "pb" => (central * tot.down, central * tot.up),
        "rel_percent" => (tot.down * 100.0, tot.up * 100.0),
        "rel" => (tot.down, tot.up),
        other => {
            return Err(format!(
                "golden entry '{label}' has unknown unc_unit '{other}' (expected abs, pb, rel_percent, rel)"
            )
            .into());
        }
    };
    let is_exact_single = unc.total_rule == TotalRule::Given || unc.components.len() <= 1;
    let tol = if is_exact_single { 1e-12 } else { 1e-4 };
    if (actual_down - expected_down).abs() > tol || (actual_up - expected_up).abs() > tol {
        return Err(format!(
            "golden uncertainty mismatch for '{label}' (unit={unc_unit}): pack=(-{actual_down:.6}, +{actual_up:.6}) vs golden=(-{expected_down}, +{expected_up}) [tol={tol}]"
        )
        .into());
    }
    Ok(())
}

fn validate_provenance_meta(
    label: &str,
    source_ref: &str,
    table_ref: &str,
    doi: Option<&str>,
    arxiv: Option<&str>,
    url: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    if source_ref.trim().is_empty() {
        return Err(format!("provenance entry '{label}' has empty source_ref").into());
    }
    if table_ref.trim().is_empty() {
        return Err(format!("provenance entry '{label}' has empty table_ref").into());
    }
    let has_doi = doi.is_some_and(|s| !s.trim().is_empty());
    let has_arxiv = arxiv.is_some_and(|s| !s.trim().is_empty());
    let has_url = url.is_some_and(|s| !s.trim().is_empty());
    if !has_doi && !has_arxiv && !has_url {
        return Err(format!("provenance entry '{label}' must declare doi, arxiv, or url").into());
    }
    Ok(())
}

/// Strictly validate BibTeX entry header (`@article`, `@techreport`, or `@misc`),
/// balanced braces, core fields (`title`, `year`), and LaTeX math-mode hygiene
/// (zero unescaped bare `_` or `^` outside `$...$` or verbatim URL/DOI/eprint fields).
pub fn validate_bibtex(expected_key: &str, raw: &str, kind: SourceKind) -> Result<(), String> {
    let trimmed = raw.trim();
    let expected_article = format!("@article{{{expected_key},");
    let expected_techrep = format!("@techreport{{{expected_key},");
    let expected_misc = format!("@misc{{{expected_key},");

    let valid_header = match kind {
        SourceKind::Paper => trimmed.starts_with(&expected_article),
        SourceKind::Report => {
            trimmed.starts_with(&expected_article)
                || trimmed.starts_with(&expected_techrep)
                || trimmed.starts_with(&expected_misc)
        }
        SourceKind::Twiki => trimmed.starts_with(&expected_misc),
        _ => {
            trimmed.starts_with(&expected_article)
                || trimmed.starts_with(&expected_techrep)
                || trimmed.starts_with(&expected_misc)
        }
    };
    if !valid_header {
        return Err(format!(
            "entry header for kind={kind:?} does not match expected BibTeX type with key '{expected_key}'"
        ));
    }

    let mut depth: i32 = 0;
    let mut closed_at_end = false;
    let total_chars = trimmed.chars().count();
    for (idx, ch) in trimmed.chars().enumerate() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return Err("unbalanced closing '}'".to_string());
                }
                if depth == 0 {
                    if idx + 1 == total_chars {
                        closed_at_end = true;
                    } else {
                        return Err("trailing characters after closing '}'".to_string());
                    }
                }
            }
            _ => {}
        }
    }
    if depth != 0 || !closed_at_end {
        return Err("unbalanced braces in bibtex".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.contains("title") || !lower.contains("year") {
        return Err("bibtex entry must include 'title' and 'year' fields".to_string());
    }

    check_bibtex_latex_hygiene(trimmed)?;
    Ok(())
}

/// Ensure zero unescaped bare `_` or `^` characters appear outside `$...$` math mode
/// or verbatim URL/DOI/eprint fields in any BibTeX entry (prevents `pdflatex` `Missing $ inserted`).
pub fn check_bibtex_latex_hygiene(bibtex: &str) -> Result<(), String> {
    let bytes = bibtex.as_bytes();
    let Some(first_comma) = bibtex.find(',') else {
        return Err("missing comma after citation key".to_string());
    };
    let mut i = first_comma + 1;
    let end = bibtex.len().saturating_sub(1);

    const VERBATIM_FIELDS: &[&str] = &[
        "url",
        "doi",
        "eprint",
        "archiveprefix",
        "primaryclass",
        "issn",
        "isbn",
    ];

    while i < end {
        // Skip whitespace and commas.
        while i < end && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= end {
            break;
        }
        // Parse field name up to '='.
        let name_start = i;
        while i < end && bytes[i] != b'=' {
            i += 1;
        }
        if i >= end {
            break;
        }
        let field_name = bibtex[name_start..i].trim().to_ascii_lowercase();
        i += 1; // skip '='
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            break;
        }

        // Parse field value (braced `{...}`, quoted `"..."`, or bare token).
        let (val_start, val_end) = if bytes[i] == b'{' {
            let start = i + 1;
            let mut depth = 1i32;
            i += 1;
            while i < end && depth > 0 {
                if bytes[i] == b'\\' && i + 1 < end {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'{' {
                    depth += 1;
                } else if bytes[i] == b'}' {
                    depth -= 1;
                }
                i += 1;
            }
            (start, i.saturating_sub(1))
        } else if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < end && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < end {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            let stop = i;
            if i < end {
                i += 1;
            }
            (start, stop)
        } else {
            let start = i;
            while i < end && bytes[i] != b',' {
                i += 1;
            }
            (start, i)
        };

        if VERBATIM_FIELDS.contains(&field_name.as_str()) {
            continue;
        }

        let val = &bibtex[val_start..val_end];
        check_latex_field_value(&field_name, val)?;
    }
    Ok(())
}

fn check_latex_field_value(field_name: &str, val: &str) -> Result<(), String> {
    let chars: Vec<char> = val.chars().collect();
    let mut i = 0usize;
    let mut in_math = false;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            // Check for `\url{...}` verbatim block inside e.g. `howpublished` or `note`.
            let rest: String = chars[i..].iter().collect();
            if rest.starts_with("\\url{") {
                i += 5;
                let mut depth = 1i32;
                while i < chars.len() && depth > 0 {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 2;
                        continue;
                    }
                    if chars[i] == '{' {
                        depth += 1;
                    } else if chars[i] == '}' {
                        depth -= 1;
                    }
                    i += 1;
                }
                continue;
            }
            // Skip escaped character (`\_`, `\^`, `\$`, `\\`, etc.).
            i += 2;
            continue;
        }
        if ch == '$' {
            in_math = !in_math;
            i += 1;
            continue;
        }
        if (ch == '_' || ch == '^') && !in_math {
            return Err(format!(
                "unescaped '{ch}' outside math mode in BibTeX field '{field_name}': \"{val}\""
            ));
        }
        i += 1;
    }
    if in_math {
        return Err(format!(
            "unclosed '$' math mode in BibTeX field '{field_name}': \"{val}\""
        ));
    }
    Ok(())
}

pub fn process_grid_desc(grid: &ProcessGrid) -> String {
    match grid {
        ProcessGrid::Scalar(_) => "scalar (1)".to_string(),
        ProcessGrid::Grid1D(g) => {
            let n = g.nodes_x().len();
            let noun = if n == 1 { "node" } else { "nodes" };
            format!("1D `{}` ({n} {noun})", g.axis.name)
        }
        ProcessGrid::RectilinearND(g) => format!("{}D rectilinear", g.axes.len()),
        ProcessGrid::DiscreteND(g) => format!("{}D discrete", g.axes.len()),
        _ => "other".to_string(),
    }
}

fn verify_native_conversion(
    label: &str,
    native_val: f64,
    native_unit: &str,
    printed_pb: f64,
) -> Result<(), Box<dyn Error>> {
    let factor = match native_unit {
        "mb" => 1.0e9,
        "nb" => 1.0e3,
        "pb" => 1.0,
        "fb" => 1.0e-3,
        other => {
            return Err(
                format!("provenance entry '{label}' has unknown native_unit '{other}'").into(),
            );
        }
    };
    let expected_pb = native_val * factor;
    let rel = (expected_pb - printed_pb).abs() / printed_pb.abs().max(1e-30);
    if rel > 1e-12 {
        return Err(format!(
            "provenance entry '{label}' native_value {native_val} {native_unit} ({expected_pb} pb) disagrees with printed {printed_pb} pb"
        )
        .into());
    }
    Ok(())
}

fn dir_bytes_recursive(dir: &Path) -> Result<u64, Box<dyn Error>> {
    let mut total = 0u64;
    for path in collect_files_recursive(dir)? {
        total += fs::metadata(&path)?.len();
    }
    Ok(total)
}

fn collect_files_recursive(dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut files = Vec::new();
    if !dir.exists() {
        return Ok(files);
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .map(|res| res.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files.extend(collect_files_recursive(&path)?);
        } else if path.is_file() {
            files.push(path);
        }
    }
    Ok(files)
}
