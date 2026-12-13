//! # Public Provenance & Zero-Black-Box Audit Suite
//!
//! Designed for physicists and Analysis Review Committee (ARC) referees auditing `hep-xsec`:
//! every number shipped in `hep-xsec-data` is checked offline for:
//!
//! 1. **Honest per-pack & per-source licensing:** every bundled pack declares an approved
//!    SPDX identifier (`CC-BY-4.0`, `CC0-1.0`, or `LicenseRef-*-Mixed` where CERN TWiki summary
//!    tables are included) matching `BundledPack` metadata, every `[[source]]` declares explicit
//!    `kind` and `license`, and any pack asserting `CC-BY-4.0` or `CC0-1.0` exclusively cites
//!    `CC-BY-4.0`/`CC0-1.0` sources.
//! 2. **Primary bibliographic traceability & BibTeX LaTeX hygiene:** every `[[source]]` carries
//!    identifiers matching its `kind` (DOI/arXiv for papers, URL+accessed for TWiki, DOI/arXiv/URL
//!    for reports) and a syntactically balanced, LaTeX-clean BibTeX record (`@article`,
//!    `@techreport`, or `@misc`) with zero bare `_`/`^` outside math mode or verbatim URL/DOI fields.
//! 3. **Explicit theory input schemes:** every bundled cross-section process explicitly declares
//!    both `inputs.pdf` and `inputs.m_top` so mixed-scheme analyses trigger `XS016`.
//! 4. **1-to-1 value-as-printed & uncertainty ledger coverage:** 100% of bundled processes and
//!    branching ratios match their primary-paper/working-group transcription in
//!    `crates/hep-xsec-data/provenance/golden_values.toml` (`[[golden]]` + `[[golden_param]]`) and
//!    `provenance/golden_br.toml` (`[[golden_br]]`) bit-for-bit (`f64::to_bits()`) for central
//!    values, check `printed_unc_down`/`printed_unc_up` uncertainty digits, and tag derived PDG BR
//!    sums with `derived = true` and `EntryOrigin::Derived`.
//! 5. **Analysis Note table, BibTeX, JSON & CSV auditability:** end-to-end verification that
//!    `export_table` (`default`, `siunitx`, `longtable`, `group_by = Era`) stamps `lock_sha256`
//!    in `\caption{...}`, emits explicit footnotes for every `[[override]]` and `SuppressedLint`,
//!    and achieves 1-to-1 zero-dangling resolution between `\cite{...}` keys and `export_bibtex`,
//!    while `export_json` and `export_csv` preserve `lock_sha256`, factor breakdowns, and
//!    strictly comment-free CSV formatting.

use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::export::{
    cited_keys, export_bibtex, export_csv, export_json, export_table, ExportPayload, LatexGroupBy,
    LatexOptions, LatexTableFormat,
};
use hep_xsec::{
    build_lock, AnalysisManifest, EntryOrigin, LockOptions, Pack, PackRegistry, SourceKind,
    SqrtSGeV, TheoryUnc, TotalRule,
};
use serde::Deserialize;

const OPEN_CC_LICENSES: &[&str] = &["CC-BY-4.0", "CC0-1.0"];
const ALLOWED_PACK_LICENSES: &[&str] = &[
    "CC-BY-4.0",
    "CC0-1.0",
    "LicenseRef-LHCTopWG-Mixed",
    "LicenseRef-LHCHWG-Mixed",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenValuesFile {
    #[serde(default)]
    golden: Vec<GoldenProcessRow>,
    #[serde(default)]
    golden_param: Vec<GoldenParamRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenProcessRow {
    pack: String,
    edition: String,
    process: String,
    sqrt_s_tev: f64,
    #[serde(default)]
    m_h: Option<f64>,
    unit: String,
    printed: f64,
    #[serde(default)]
    printed_native: Option<f64>,
    #[serde(default)]
    native_unit: Option<String>,
    #[serde(default)]
    printed_unc_down: Option<f64>,
    #[serde(default)]
    printed_unc_up: Option<f64>,
    #[serde(default)]
    derived_total_unc_down: Option<f64>,
    #[serde(default)]
    derived_total_unc_up: Option<f64>,
    #[serde(default)]
    printed_components: BTreeMap<String, [f64; 2]>,
    unc_unit: String,
    source_ref: String,
    #[serde(default)]
    doi: Option<String>,
    #[serde(default)]
    arxiv: Option<String>,
    #[serde(default)]
    url: Option<String>,
    table_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenParamRow {
    pack: String,
    edition: String,
    process: String,
    sqrt_s_tev: f64,
    params: BTreeMap<String, f64>,
    unit: String,
    printed: f64,
    #[serde(default)]
    printed_native: Option<f64>,
    #[serde(default)]
    native_unit: Option<String>,
    printed_unc_down: f64,
    printed_unc_up: f64,
    unc_unit: String,
    source_ref: String,
    #[serde(default)]
    doi: Option<String>,
    #[serde(default)]
    arxiv: Option<String>,
    #[serde(default)]
    url: Option<String>,
    table_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenBrFile {
    #[serde(default)]
    golden_br: Vec<GoldenBrRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenBrRow {
    pack: String,
    edition: String,
    br: String,
    #[serde(default)]
    m_h: Option<f64>,
    printed: f64,
    printed_unc_down: f64,
    printed_unc_up: f64,
    unc_unit: String,
    #[serde(default)]
    derived: bool,
    source_ref: String,
    #[serde(default)]
    doi: Option<String>,
    #[serde(default)]
    arxiv: Option<String>,
    #[serde(default)]
    url: Option<String>,
    table_ref: String,
}

/// Strictly validate a BibTeX record matches its `SourceKind`, has balanced braces closing at the
/// end, and contains `title` and `year`.
fn assert_valid_primary_bibtex(pack_label: &str, key: &str, kind: SourceKind, raw: &str) {
    let trimmed = raw.trim();
    let expected_article = format!("@article{{{key},");
    let expected_techrep = format!("@techreport{{{key},");
    let expected_misc = format!("@misc{{{key},");
    let header_ok = match kind {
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
    assert!(
        header_ok,
        "{pack_label} source '{key}' (kind={kind:?}) has unexpected BibTeX header"
    );

    let mut depth: i32 = 0;
    let mut closed_at_end = false;
    let total_chars = trimmed.chars().count();
    for (idx, ch) in trimmed.chars().enumerate() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                assert!(
                    depth >= 0,
                    "{pack_label} source '{key}' has unbalanced closing '}}' in BibTeX"
                );
                if depth == 0 {
                    assert_eq!(
                        idx + 1,
                        total_chars,
                        "{pack_label} source '{key}' has trailing text after closing '}}'"
                    );
                    closed_at_end = true;
                }
            }
            _ => {}
        }
    }
    assert!(
        depth == 0 && closed_at_end,
        "{pack_label} source '{key}' has unbalanced braces in BibTeX"
    );

    let lower = trimmed.to_ascii_lowercase();
    assert!(
        lower.contains("title") && lower.contains("year"),
        "{pack_label} source '{key}' BibTeX must declare both 'title' and 'year'"
    );
}

/// Extract every citation key from all `\cite{...}` commands in a rendered LaTeX document.
fn extract_latex_cite_keys(latex: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut rest = latex;
    while let Some(pos) = rest.find("\\cite{") {
        let after = &rest[pos + "\\cite{".len()..];
        let end = after
            .find('}')
            .expect("every \\cite{ in rendered LaTeX must have a matching '}'");
        for key in after[..end].split(',') {
            let trimmed = key.trim();
            assert!(!trimmed.is_empty(), "empty key inside \\cite{{...}}");
            keys.insert(trimmed.to_string());
        }
        rest = &after[end + 1..];
    }
    keys
}

/// Extract every `@<type>{<key>,` entry key from a rendered BibTeX file and verify balanced braces.
fn extract_bibtex_entry_keys(bib: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut depth: i32 = 0;
    for line in bib.lines() {
        let trimmed = line.trim();
        if depth == 0 && trimmed.starts_with('@') {
            let open = trimmed.find('{').expect("BibTeX header must contain '{'");
            let comma = trimmed[open + 1..]
                .find(',')
                .expect("BibTeX header must contain ',' after key");
            let key = trimmed[open + 1..open + 1 + comma].trim();
            assert!(!key.is_empty(), "empty BibTeX citation key in header");
            assert!(
                keys.insert(key.to_string()),
                "duplicate BibTeX entry key '{key}'"
            );
        }
        for ch in trimmed.chars() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    assert!(depth >= 0, "unbalanced closing '}}' in exported BibTeX");
                }
                _ => {}
            }
        }
    }
    assert_eq!(depth, 0, "unclosed '{{' in exported BibTeX");
    keys
}

/// Verify native printed cross section agrees with `printed` (pb) to better than `1e-12`.
fn assert_native_unit_consistent(label: &str, native_val: f64, native_unit: &str, printed_pb: f64) {
    let factor = match native_unit {
        "mb" => 1.0e9,
        "nb" => 1.0e3,
        "pb" => 1.0,
        "fb" => 1.0e-3,
        other => panic!("{label}: unexpected native_unit '{other}'"),
    };
    let expected_pb = native_val * factor;
    let rel = (expected_pb - printed_pb).abs() / printed_pb.abs().max(1e-30);
    assert!(
        rel <= 1e-12,
        "{label}: native {native_val} {native_unit} ({expected_pb} pb) disagrees with printed {printed_pb} pb"
    );
}

#[test]
fn all_bundled_packs_satisfy_license_bibtex_and_theory_input_guarantees() {
    let mut reg = PackRegistry::new();
    let mut total_processes = 0usize;
    let mut total_brs = 0usize;

    assert!(
        !hep_xsec_data::ALL_PACKS.is_empty(),
        "hep-xsec-data must bundle reference packs"
    );

    for bp in hep_xsec_data::ALL_PACKS {
        let pack_label = format!("{}@{}", bp.id, bp.edition);

        // 1. Honest per-pack SPDX license policy (CC-BY-4.0 / CC0-1.0 or explicit Mixed).
        assert!(
            ALLOWED_PACK_LICENSES.contains(&bp.license),
            "{pack_label} has disallowed BundledPack license '{}'",
            bp.license
        );

        let pack = Pack::from_toml_str(bp.content, |name| {
            bp.tables.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        })
        .unwrap_or_else(|e| panic!("failed to parse bundled pack {pack_label}: {e}"));

        assert_eq!(pack.id, bp.id);
        assert_eq!(pack.edition, bp.edition);
        assert_eq!(pack.license, bp.license);
        assert!(
            ALLOWED_PACK_LICENSES.contains(&pack.license.as_str()),
            "{pack_label} declares disallowed pack.toml license '{}'",
            pack.license
        );

        // 2. Every [[source]] must carry explicit kind, license, resolvable identifier, and BibTeX.
        assert!(
            !pack.sources.is_empty(),
            "{pack_label} must declare at least one [[source]]"
        );
        for (key, src) in &pack.sources {
            let kind = src.kind.unwrap_or_else(|| {
                panic!("{pack_label} source '{key}' must declare explicit kind")
            });
            let src_lic = src
                .license
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    panic!("{pack_label} source '{key}' must declare explicit non-empty license")
                });
            assert!(!src_lic.is_empty());

            let has_doi = src.doi.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_arxiv = src.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_url = src.url.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_accessed = src
                .accessed
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            match kind {
                SourceKind::Paper => assert!(
                    has_doi || has_arxiv,
                    "{pack_label} paper source '{key}' must specify a non-empty DOI or arXiv ID"
                ),
                SourceKind::Twiki => assert!(
                    has_url && has_accessed,
                    "{pack_label} twiki source '{key}' must specify non-empty url and accessed date"
                ),
                _ => assert!(
                    has_doi || has_arxiv || has_url,
                    "{pack_label} source '{key}' must specify a non-empty DOI, arXiv ID, or URL"
                ),
            }
            let bibtex = src
                .bibtex
                .as_deref()
                .unwrap_or_else(|| panic!("{pack_label} source '{key}' is missing bibtex"));
            assert_valid_primary_bibtex(&pack_label, key, kind, bibtex);
        }

        let pack_claims_open_cc = OPEN_CC_LICENSES.contains(&pack.license.as_str());

        // 3. Every theory process must explicitly record `inputs.pdf` and `inputs.m_top`
        //    and reference a declared source key.
        for proc in &pack.processes {
            let src = pack.sources.get(&proc.source).unwrap_or_else(|| {
                panic!(
                    "{pack_label} process '{}' references unknown source '{}'",
                    proc.id, proc.source
                )
            });
            if pack_claims_open_cc {
                let src_lic = src.license.as_deref().unwrap_or("");
                assert!(
                    OPEN_CC_LICENSES.contains(&src_lic),
                    "{pack_label} claims '{}' but process '{}' cites '{}' with license '{src_lic}'",
                    pack.license,
                    proc.id,
                    proc.source
                );
            }
            assert!(
                proc.inputs
                    .pdf
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()),
                "{pack_label} process '{}' ({} TeV) must declare explicit inputs.pdf",
                proc.id,
                proc.sqrt_s.tev()
            );
            assert!(
                proc.inputs.m_top.is_some_and(|m| m.is_finite() && m > 0.0),
                "{pack_label} process '{}' ({} TeV) must declare explicit positive inputs.m_top",
                proc.id,
                proc.sqrt_s.tev()
            );
            total_processes += 1;
        }

        // 4. Every branching ratio must reference a declared source key.
        for br in &pack.branching_ratios {
            let src = pack.sources.get(&br.source).unwrap_or_else(|| {
                panic!(
                    "{pack_label} BR '{}' references unknown source '{}'",
                    br.id, br.source
                )
            });
            if pack_claims_open_cc {
                let src_lic = src.license.as_deref().unwrap_or("");
                assert!(
                    OPEN_CC_LICENSES.contains(&src_lic),
                    "{pack_label} claims '{}' but BR '{}' cites '{}' with license '{src_lic}'",
                    pack.license,
                    br.id,
                    br.source
                );
            }
            total_brs += 1;
        }

        reg.mount(pack).expect("bundled pack mounts cleanly");
    }

    reg.check_alias_uniqueness()
        .expect("bundled pack aliases must be globally unique");
    assert!(total_processes > 0 && total_brs > 0);
}

#[test]
fn golden_provenance_ledgers_match_1_to_1_down_to_exact_printed_bits() {
    let reg = hep_xsec::bundled_registry().expect("bundled packs load cleanly");

    // Collect the exact set of bundled processes and branching ratios.
    let mut expected_processes: BTreeSet<(String, String, String, u32)> = BTreeSet::new();
    let mut expected_brs: BTreeSet<(String, String, String)> = BTreeSet::new();
    for pack in reg.mounted_packs() {
        for proc in &pack.processes {
            assert!(
                expected_processes.insert((
                    pack.id.clone(),
                    pack.edition.clone(),
                    proc.id.to_string(),
                    proc.sqrt_s.gev(),
                )),
                "duplicate bundled process {}@{} at {} GeV",
                proc.id,
                pack.edition,
                proc.sqrt_s.gev()
            );
        }
        for br in &pack.branching_ratios {
            assert!(
                expected_brs.insert((pack.id.clone(), pack.edition.clone(), br.id.to_string())),
                "duplicate bundled BR {}@{}",
                br.id,
                pack.edition
            );
        }
    }

    // Parse both provenance ledgers directly from `hep-xsec-data`.
    let gv: GoldenValuesFile = toml::from_str(hep_xsec_data::GOLDEN_VALUES_TOML)
        .expect("golden_values.toml parses cleanly");
    let gb: GoldenBrFile =
        toml::from_str(hep_xsec_data::GOLDEN_BR_TOML).expect("golden_br.toml parses cleanly");

    let mut covered_processes: BTreeSet<(String, String, String, u32)> = BTreeSet::new();

    for row in &gv.golden {
        assert_eq!(
            row.unit, "pb",
            "golden row {} must use unit='pb'",
            row.process
        );
        assert!(!row.source_ref.trim().is_empty());
        assert!(!row.table_ref.trim().is_empty());
        assert!(
            row.doi.as_deref().is_some_and(|s| !s.trim().is_empty())
                || row.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty())
                || row.url.as_deref().is_some_and(|s| !s.trim().is_empty()),
            "golden row {} must record DOI, arXiv, or URL",
            row.process
        );

        let sqrt_s = SqrtSGeV::from_tev(row.sqrt_s_tev).unwrap();
        let mut params = BTreeMap::new();
        if let Some(mh) = row.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let slug = row
            .process
            .split_once(':')
            .map(|(_, s)| s)
            .unwrap_or(&row.process);
        let pinned_query = format!("{}@{}:{slug}", row.pack, row.edition);
        let out = reg
            .lookup(&pinned_query, sqrt_s, &params)
            .unwrap_or_else(|e| {
                panic!(
                    "golden lookup failed for {}@{}: {e}",
                    row.process, row.edition
                )
            });

        assert_eq!(out.pack.id, row.pack);
        assert_eq!(out.pack.edition, row.edition);
        assert!(
            out.eval.exact_node,
            "golden row {}@{} (m_h={:?}) must hit an exact tabulated node",
            row.process, row.edition, row.m_h
        );
        assert_eq!(
            out.eval.xsec.pb().to_bits(),
            row.printed.to_bits(),
            "bit-exact printed-digit mismatch for {}@{} ({} TeV, m_h={:?}): pack={} pb vs golden={} pb",
            row.process,
            row.edition,
            row.sqrt_s_tev,
            row.m_h,
            out.eval.xsec.pb(),
            row.printed
        );

        if let (Some(nv), Some(nu)) = (row.printed_native, row.native_unit.as_deref()) {
            assert_native_unit_consistent(&row.process, nv, nu, row.printed);
        }

        covered_processes.insert((
            row.pack.clone(),
            row.edition.clone(),
            row.process.clone(),
            sqrt_s.gev(),
        ));
    }

    for row in &gv.golden_param {
        assert_eq!(row.unit, "pb");
        assert!(!row.source_ref.trim().is_empty());
        assert!(!row.table_ref.trim().is_empty());
        assert!(
            row.doi.as_deref().is_some_and(|s| !s.trim().is_empty())
                || row.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty())
                || row.url.as_deref().is_some_and(|s| !s.trim().is_empty())
        );

        let sqrt_s = SqrtSGeV::from_tev(row.sqrt_s_tev).unwrap();
        let out = reg
            .lookup(&row.process, sqrt_s, &row.params)
            .unwrap_or_else(|e| {
                panic!(
                    "golden_param lookup failed for {}@{} ({:?}): {e}",
                    row.process, row.edition, row.params
                )
            });

        assert_eq!(out.pack.id, row.pack);
        assert_eq!(out.pack.edition, row.edition);
        assert!(out.eval.exact_node);
        assert_eq!(
            out.eval.xsec.pb().to_bits(),
            row.printed.to_bits(),
            "bit-exact mismatch for golden_param {}@{} ({:?})",
            row.process,
            row.edition,
            row.params
        );

        if let (Some(nv), Some(nu)) = (row.printed_native, row.native_unit.as_deref()) {
            assert_native_unit_consistent(&row.process, nv, nu, row.printed);
        }

        covered_processes.insert((
            row.pack.clone(),
            row.edition.clone(),
            row.process.clone(),
            sqrt_s.gev(),
        ));
    }

    assert_eq!(
        expected_processes, covered_processes,
        "1-to-1 mismatch between bundled processes and golden_values.toml"
    );

    let mut covered_brs: BTreeSet<(String, String, String)> = BTreeSet::new();
    for row in &gb.golden_br {
        assert!(!row.source_ref.trim().is_empty());
        assert!(!row.table_ref.trim().is_empty());
        assert!(
            row.doi.as_deref().is_some_and(|s| !s.trim().is_empty())
                || row.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty())
                || row.url.as_deref().is_some_and(|s| !s.trim().is_empty())
        );

        let (pack, br) = reg
            .resolve_br(&row.br)
            .unwrap_or_else(|e| panic!("golden_br lookup failed for {}: {e}", row.br));
        assert_eq!(pack.id, row.pack);
        assert_eq!(pack.edition, row.edition);

        let mut params = BTreeMap::new();
        if let Some(mh) = row.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let (val, _) = br.evaluate(&params).unwrap();
        assert_eq!(
            val.to_bits(),
            row.printed.to_bits(),
            "bit-exact BR mismatch for {}@{} (m_h={:?}): pack={} vs golden={}",
            row.br,
            row.edition,
            row.m_h,
            val,
            row.printed
        );

        covered_brs.insert((row.pack.clone(), row.edition.clone(), row.br.clone()));
    }

    assert_eq!(
        expected_brs, covered_brs,
        "1-to-1 mismatch between bundled BRs and golden_br.toml"
    );
}

#[test]
fn analysis_note_latex_bibtex_json_and_csv_exports_guarantee_complete_traceability() {
    let reg = hep_xsec::bundled_registry().expect("bundled packs load cleanly");

    // Realistic multi-era, multi-process LHC Run-2 + Run-3 manifest featuring:
    // - Theory-anchored ttbar with PDG W->lnu BRs (Summer22EE, 13.6 TeV)
    // - Theory-anchored Higgs ggF -> 4l with explicit YR4 4-lepton BR (Summer22EE, 13.6 TeV)
    // - Theory-anchored Run-2 ttH with an explicit compare-and-swap [[override]] (UL18, 13.0 TeV)
    // - Generator-anchored V+jets sample with an audited inline SuppressedLint (Summer23BPix, 13.6 TeV)
    let manifest_toml = r#"
schema = "xsec-analysis/0"

[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTto2L2Nu_22EE"
dataset = "/TTto2L2Nu/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "GluGluHto4L_22EE"
dataset = "/GluGluHtoZZto4L_M125p09/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
br = ["lhc-higgs-wg:br_h_to_4l"]
generator = { xsec_pb = 0.00645, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TTH_UL18"
dataset = "/ttHJetToNonbb_M125/RunIISummer20UL18/NANOAODSIM"
campaign = "UL18"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg@yr4:tth"
params = { m_h = 125.0 }
filter_eff = 0.4176
generator = { xsec_pb = 0.212, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "DYto2L_23BPix"
dataset = "/DYto2L-2Jets_MLL-50/Run3Summer23BPix/NANOAODSIM"
campaign = "Summer23BPix"
k_factor = 1.05
generator = { xsec_pb = 6230.1, source = "CMS XSDB Run3", matching = "fxfx", includes = ["matching"] }

[[sample]]
name = "RareVBS_23BPix"
dataset = "/VBS_EWK_2L/Run3Summer23BPix/NANOAODSIM"
campaign = "Summer23BPix"
k_factor = 6.5
generator = { xsec_pb = 0.12, source = "Private MadGraph gridpack", matching = "none" }
allow_lints = [
  { rule = "XS008", reason = "Approved ARC benchmark k=6.5 for EWK interference study" }
]

[[override]]
sample = "TTH_UL18"
set    = { xsec_pb = 0.2150 }
expect = { xsec_pb = 0.21176496 }
expect_rel_tol = 1e-4
reason = "ARC-approved NLO+NLL off-shell ttH benchmark update"
source = "AN-2026-001 Appendix B"
"#;

    let manifest = AnalysisManifest::from_toml_str(manifest_toml).unwrap();
    let res = build_lock(&manifest, &reg, LockOptions::default()).unwrap();
    assert_eq!(res.lint_report.denied_count(), 0);

    // Confirm both the override and the suppressed lint were actually recorded in the lockfile!
    assert!(res.lock.payload.samples["TTH_UL18"].overridden);
    assert_eq!(
        res.lock.payload.samples["TTH_UL18"]
            .override_reason
            .as_deref(),
        Some("ARC-approved NLO+NLL off-shell ttH benchmark update")
    );
    assert_eq!(
        res.lock.payload.suppressed_lints.len(),
        1,
        "RareVBS_23BPix XS008 suppression must be recorded in lock.payload.suppressed_lints"
    );
    assert_eq!(
        res.lock.payload.suppressed_lints[0].sample,
        "RareVBS_23BPix"
    );
    assert_eq!(res.lock.payload.suppressed_lints[0].code, "XS008");

    // Generate BibTeX once and verify every entry is parseable and balanced.
    let bib = export_bibtex(&res.lock);
    let bib_keys = extract_bibtex_entry_keys(&bib);
    let expected_keys = cited_keys(&res.lock);
    assert_eq!(
        bib_keys, expected_keys,
        "exported BibTeX keys must match cited_keys(lock) 1-to-1"
    );
    // Primary published and TWiki records emit real @article / @techreport / @misc entries.
    assert!(bib.contains("@misc{LHCTopWG:TtbarNNLO,"));
    assert!(bib.contains("@article{Czakon:2013goa,"));
    assert!(bib.contains("@article{PDG:2024,"));
    assert!(bib.contains("@article{LHCHXSWG:2016yr4,"));
    assert!(bib.contains("@techreport{LHCHWG:2024interim,"));

    // Test all four Analysis Note LaTeX configurations requested for referees:
    let configs = [
        ("default", LatexOptions::default()),
        ("siunitx", LatexOptions::new().with_siunitx(true)),
        ("longtable", LatexOptions::new().with_longtable(true)),
        (
            "group_by_era",
            LatexOptions::new()
                .with_group_by(LatexGroupBy::Era)
                .with_siunitx(true)
                .with_longtable(true)
                .with_caption("Run-2 and Run-3 MC cross sections"),
        ),
    ];

    for (label, opts) in configs {
        let tex = export_table(&res.lock, &opts)
            .unwrap_or_else(|e| panic!("export_table ({label}) failed: {e}"));

        // 1. Exact lock_sha256 stamped inside `\caption{...}`.
        let cap_start = tex
            .find("\\caption{")
            .unwrap_or_else(|| panic!("{label}: missing \\caption{{...}}"));
        let cap_line = tex[cap_start..]
            .lines()
            .next()
            .expect("caption line present");
        assert!(
            cap_line.contains(&res.lock.lock_sha256),
            "{label}: \\caption must contain exact lock_sha256"
        );

        // 2. Override reason and suppressed lint reason MUST appear as explicit footnotes.
        assert!(
            tex.contains("ARC-approved NLO+NLL off-shell ttH benchmark update"),
            "{label}: override reason missing from footnotes"
        );
        assert!(
            tex.contains("Approved ARC benchmark k=6.5 for EWK interference study"),
            "{label}: SuppressedLint reason missing from footnotes"
        );
        assert!(
            tex.contains("Suppressed XS008"),
            "{label}: SuppressedLint code missing from footnotes"
        );

        // 3. Every `\cite{...}` key resolves 1-to-1 against `export_bibtex` (zero dangling cites!).
        let tex_cite_keys = extract_latex_cite_keys(&tex);
        assert_eq!(
            tex_cite_keys, bib_keys,
            "{label}: LaTeX \\cite{{...}} keys must match exported .bib keys 1-to-1"
        );

        // 4. Mode-specific structural guarantees.
        if opts.siunitx {
            assert!(
                tex.contains("\\num{"),
                "{label}: siunitx=true must format numbers with \\num{{...}}"
            );
        }
        if opts.longtable {
            assert!(tex.contains("\\begin{longtable}") && tex.contains("\\end{longtable}"));
            assert!(tex.contains("\\endfirsthead") && tex.contains("\\endlastfoot"));
        } else {
            assert!(tex.contains("\\begin{table}") && tex.contains("\\begin{tabular}"));
        }
        if opts.group_by == LatexGroupBy::Era {
            assert!(tex.contains("\\textbf{Summer22EE}"));
            assert!(tex.contains("\\textbf{Summer23BPix}"));
            assert!(tex.contains("\\textbf{UL18}"));
        }
    }

    // Also verify Markdown table mode carries lock_sha256 and footnotes cleanly.
    let md = export_table(
        &res.lock,
        &LatexOptions::new()
            .with_format(LatexTableFormat::Markdown)
            .with_group_by(LatexGroupBy::Era),
    )
    .unwrap();
    assert!(md.contains(&res.lock.lock_sha256));
    assert!(md.contains("ARC-approved NLO+NLL off-shell ttH benchmark update"));
    assert!(md.contains("Approved ARC benchmark k=6.5 for EWK interference study"));

    // Verify `export_json`: carries exact `lock_sha256` and explicit `factors` decomposition.
    let json_text = export_json(&res.lock).unwrap();
    let exported: ExportPayload = serde_json::from_str(&json_text).unwrap();
    assert_eq!(exported.schema, "xsec-export/0");
    assert_eq!(exported.lock_sha256, res.lock.lock_sha256);
    assert_eq!(exported.samples.len(), 5);
    let tt_row = exported
        .samples
        .iter()
        .find(|r| r.name == "TTto2L2Nu_22EE")
        .unwrap();
    let tt_fac = tt_row
        .factors
        .as_ref()
        .expect("export_json must emit explicit factor breakdown");
    assert!((tt_fac.sigma_pb - 923.6).abs() < 1e-12);
    assert!((tt_fac.br - (0.3258 * 0.3258)).abs() < 1e-12);
    assert!((tt_fac.filter_eff - 1.0).abs() < 1e-12);
    assert!((tt_fac.multiplicity - 1.0).abs() < 1e-12);
    assert!((tt_fac.k_factor - 1.0).abs() < 1e-12);
    assert!((tt_fac.k_ew - 1.0).abs() < 1e-12);

    // Verify `export_csv`: strictly comment-free RFC-4180 CSV with explicit factor columns.
    let csv_text = export_csv(&res.lock).unwrap();
    assert!(
        !csv_text.lines().any(|l| l.trim_start().starts_with('#')),
        "export_csv must be strictly comment-free (RDataFrame::FromCSV / pandas safe)"
    );
    let header = csv_text.lines().next().unwrap();
    assert_eq!(
        header,
        "name,dataset,sqrt_s_tev,xsec_pb,campaign,sigma_pb,br,filter_eff,multiplicity,k_factor,k_ew,unc_down_rel,unc_up_rel,process,order,implied_k,overridden,refs"
    );
    assert_eq!(csv_text.lines().count(), 1 + 5);
}

// ============================================================================
// External Audit Named Regression Tests (Fixes 1, 7, 22)
// ============================================================================

fn assert_golden_unc_matches(
    label: &str,
    central: f64,
    unc: &TheoryUnc,
    expected_down: f64,
    expected_up: f64,
    unc_unit: &str,
) {
    assert!(
        expected_down.is_finite()
            && expected_up.is_finite()
            && expected_down >= 0.0
            && expected_up >= 0.0,
        "golden row '{label}' has invalid uncertainty ({expected_down}/{expected_up})"
    );
    let tot = unc.total().unwrap();
    let (actual_down, actual_up) = match unc_unit {
        "abs" | "pb" => (central * tot.down, central * tot.up),
        "rel_percent" => (tot.down * 100.0, tot.up * 100.0),
        "rel" => (tot.down, tot.up),
        other => panic!("golden row '{label}' has unknown unc_unit '{other}'"),
    };
    let is_exact_single = unc.total_rule == TotalRule::Given || unc.components.len() <= 1;
    let tol = if is_exact_single { 1e-12 } else { 1e-4 };
    assert!(
        (actual_down - expected_down).abs() <= tol && (actual_up - expected_up).abs() <= tol,
        "golden uncertainty mismatch for '{label}' (unit={unc_unit}): pack=(-{actual_down:.6}, +{actual_up:.6}) vs golden=(-{expected_down}, +{expected_up}) [tol={tol}]"
    );
}

fn check_bibtex_no_unescaped_tex_specials(bibtex: &str) -> Result<(), String> {
    let bytes = bibtex.as_bytes();
    let first_comma = bibtex.find(',').ok_or("missing comma after BibTeX key")?;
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
        while i < end && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= end {
            break;
        }
        let name_start = i;
        while i < end && bytes[i] != b'=' {
            i += 1;
        }
        if i >= end {
            break;
        }
        let field_name = bibtex[name_start..i].trim().to_ascii_lowercase();
        i += 1;
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            break;
        }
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
        let chars: Vec<char> = val.chars().collect();
        let mut j = 0usize;
        let mut in_math = false;
        while j < chars.len() {
            let ch = chars[j];
            if ch == '\\' {
                let rest: String = chars[j..].iter().collect();
                if rest.starts_with("\\url{") {
                    j += 5;
                    let mut depth = 1i32;
                    while j < chars.len() && depth > 0 {
                        if chars[j] == '\\' && j + 1 < chars.len() {
                            j += 2;
                            continue;
                        }
                        if chars[j] == '{' {
                            depth += 1;
                        } else if chars[j] == '}' {
                            depth -= 1;
                        }
                        j += 1;
                    }
                    continue;
                }
                j += 2;
                continue;
            }
            if ch == '$' {
                in_math = !in_math;
                j += 1;
                continue;
            }
            if (ch == '_' || ch == '^') && !in_math {
                return Err(format!(
                    "unescaped '{ch}' outside math mode in BibTeX field '{field_name}': \"{val}\""
                ));
            }
            j += 1;
        }
        if in_math {
            return Err(format!(
                "unclosed '$' math mode in BibTeX field '{field_name}': \"{val}\""
            ));
        }
    }
    Ok(())
}

#[test]
fn every_bundled_source_license_is_cc_by_or_cc0_per_process() {
    assert_eq!(hep_xsec_data::ALL_PACKS.len(), 6);
    let mut mixed_twiki_count = 0usize;
    let mut pure_cc_packs = BTreeSet::new();
    let mut mixed_packs = BTreeSet::new();

    for bp in hep_xsec_data::ALL_PACKS {
        let pack_label = format!("{}@{}", bp.id, bp.edition);
        let pack = Pack::from_toml_str(bp.content, |name| {
            bp.tables.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        })
        .unwrap();

        // Every [[source]] in every bundled pack MUST declare an explicit non-empty license.
        for (key, src) in &pack.sources {
            let lic = src
                .license
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    panic!("{pack_label} source '{key}' must declare an explicit non-empty license")
                });
            assert!(!lic.is_empty());
        }

        let claims_cc = OPEN_CC_LICENSES.contains(&pack.license.as_str());
        if claims_cc {
            pure_cc_packs.insert(pack_label.clone());
        } else {
            assert!(
                pack.license.starts_with("LicenseRef-") && pack.license.ends_with("-Mixed"),
                "{pack_label} non-CC pack must honestly declare LicenseRef-*-Mixed, got '{}'",
                pack.license
            );
            mixed_packs.insert(pack_label.clone());
        }

        for proc in &pack.processes {
            let src = &pack.sources[&proc.source];
            let src_lic = src.license.as_deref().unwrap();
            if claims_cc {
                assert!(
                    OPEN_CC_LICENSES.contains(&src_lic),
                    "{pack_label} declares '{}' so process '{}' primary source '{}' must be CC-BY-4.0/CC0-1.0 (got '{src_lic}')",
                    pack.license,
                    proc.id,
                    proc.source
                );
            } else {
                let is_open_cc = OPEN_CC_LICENSES.contains(&src_lic);
                let is_twiki = src_lic.starts_with("LicenseRef-") && src_lic.ends_with("-TWiki");
                assert!(
                    is_open_cc || is_twiki,
                    "{pack_label} process '{}' primary source '{}' must declare CC-BY-4.0/CC0-1.0 or LicenseRef-*-TWiki (got '{src_lic}')",
                    proc.id,
                    proc.source
                );
                if is_twiki {
                    mixed_twiki_count += 1;
                }
            }
        }

        for br in &pack.branching_ratios {
            let src = &pack.sources[&br.source];
            let src_lic = src.license.as_deref().unwrap();
            assert!(
                OPEN_CC_LICENSES.contains(&src_lic),
                "{pack_label} BR '{}' primary source '{}' must be CC-BY-4.0/CC0-1.0 (got '{src_lic}')",
                br.id,
                br.source
            );
        }
    }

    assert_eq!(
        pure_cc_packs,
        BTreeSet::from([
            "lhc-higgs-wg@r5-2026".to_string(),
            "lhc-top-rare@2025.05".to_string(),
            "pdg-br@2026".to_string()
        ])
    );
    assert_eq!(
        mixed_packs,
        BTreeSet::from([
            "lhc-higgs-wg@interim-2024".to_string(),
            "lhc-higgs-wg@yr4".to_string(),
            "lhc-top@2026.12".to_string(),
        ])
    );
    assert!(
        mixed_twiki_count > 0,
        "mixed packs must explicitly tag their TWiki-sourced entries"
    );
}

#[test]
fn golden_rows_marked_derived_are_not_called_printed() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let gb: GoldenBrFile = toml::from_str(hep_xsec_data::GOLDEN_BR_TOML).unwrap();

    // Verify dropped SM-assumption `t_to_wq` no longer exists in pdg-br@2026.
    assert!(reg.resolve_br("pdg-br:t_to_wq").is_err());

    let mut derived_ids = BTreeSet::new();
    for row in &gb.golden_br {
        let (_, br) = reg.resolve_br(&row.br).unwrap();
        let origin = br
            .origin
            .as_ref()
            .unwrap_or_else(|| panic!("bundled BR '{}' is missing origin", row.br));
        match origin {
            EntryOrigin::Derived { inputs, .. } => {
                assert!(
                    row.derived,
                    "derived BR '{}' MUST set derived = true in golden_br.toml",
                    row.br
                );
                assert!(
                    !inputs.is_empty(),
                    "derived BR '{}' must declare explicit inputs",
                    row.br
                );
                assert!(
                    !row.table_ref.to_ascii_lowercase().contains("as printed"),
                    "derived BR '{}' must never claim 'as printed' in table_ref: '{}'",
                    row.br,
                    row.table_ref
                );
                derived_ids.insert(row.br.clone());
            }
            EntryOrigin::Transcribed { .. } => {
                assert!(
                    !row.derived,
                    "transcribed BR '{}' must NOT set derived = true in golden_br.toml",
                    row.br
                );
            }
            other => panic!("unexpected origin {other:?} on bundled BR '{}'", row.br),
        }
    }

    assert_eq!(
        derived_ids,
        BTreeSet::from([
            "pdg-br:tau_to_hadnu".to_string(),
            "pdg-br:tau_to_lnunu".to_string(),
            "pdg-br:w_to_lnu".to_string(),
            "pdg-br:z_to_emu".to_string(),
            "pdg-br:z_to_ll".to_string(),
        ])
    );
}

#[test]
fn golden_ledger_checks_uncertainty_digits() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let gv: GoldenValuesFile = toml::from_str(hep_xsec_data::GOLDEN_VALUES_TOML).unwrap();
    let gb: GoldenBrFile = toml::from_str(hep_xsec_data::GOLDEN_BR_TOML).unwrap();

    for row in &gv.golden {
        let sqrt_s = SqrtSGeV::from_tev(row.sqrt_s_tev).unwrap();
        let mut params = BTreeMap::new();
        if let Some(mh) = row.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let slug = row
            .process
            .split_once(':')
            .map(|(_, s)| s)
            .unwrap_or(&row.process);
        let pinned_query = format!("{}@{}:{slug}", row.pack, row.edition);
        let out = reg.lookup(&pinned_query, sqrt_s, &params).unwrap();
        let label = format!(
            "{}@{} ({} TeV, m_h={:?})",
            row.process, row.edition, row.sqrt_s_tev, row.m_h
        );
        let (exp_dn, exp_up) = match (
            row.printed_unc_down,
            row.printed_unc_up,
            row.derived_total_unc_down,
            row.derived_total_unc_up,
        ) {
            (Some(d), Some(u), None, None) => {
                if row.edition == "r5-2026" {
                    assert_eq!(
                        out.eval.unc.total_rule,
                        TotalRule::Given,
                        "{label}: quadrature r5-2026 row must use derived_total_unc_*"
                    );
                }
                (d, u)
            }
            (None, None, Some(d), Some(u)) => (d, u),
            other => panic!(
                "{label}: invalid combination of printed_unc_* and derived_total_unc_*: {other:?}"
            ),
        };
        assert_golden_unc_matches(
            &label,
            out.eval.xsec.pb(),
            &out.eval.unc,
            exp_dn,
            exp_up,
            &row.unc_unit,
        );
        if !row.printed_components.is_empty() || row.edition == "r5-2026" {
            assert_eq!(
                row.printed_components.len(),
                out.eval.unc.components.len(),
                "{label}: printed_components count mismatch"
            );
            for (cname, &[cd, cu]) in &row.printed_components {
                let comp = out
                    .eval
                    .unc
                    .components
                    .get(cname)
                    .unwrap_or_else(|| panic!("{label}: missing component '{cname}'"));
                let (ad, au) = match row.unc_unit.as_str() {
                    "abs" | "pb" => (out.eval.xsec.pb() * comp.down, out.eval.xsec.pb() * comp.up),
                    "rel_percent" => (comp.down * 100.0, comp.up * 100.0),
                    "rel" => (comp.down, comp.up),
                    other => panic!("{label}: unknown unc_unit '{other}'"),
                };
                assert!(
                    (ad - cd).abs() <= 1e-12 && (au - cu).abs() <= 1e-12,
                    "{label}: component '{cname}' mismatch pack=(-{ad}, +{au}) vs printed=(-{cd}, +{cu})"
                );
            }
        }
    }

    // Verify all 420 lhc-higgs-wg@r5-2026 tabulated nodes are covered in golden_values.toml.
    let r5_golden_nodes: BTreeSet<(String, u32, u64)> = gv
        .golden
        .iter()
        .filter(|r| r.pack == "lhc-higgs-wg" && r.edition == "r5-2026")
        .map(|r| {
            (
                r.process.clone(),
                SqrtSGeV::from_tev(r.sqrt_s_tev).unwrap().gev(),
                r.m_h.expect("r5 golden row must set m_h").to_bits(),
            )
        })
        .collect();
    let r5_pack = reg.get_pack("lhc-higgs-wg", "r5-2026").unwrap();
    let mut r5_expected_nodes: BTreeSet<(String, u32, u64)> = BTreeSet::new();
    for proc in &r5_pack.processes {
        if let hep_xsec::ProcessGrid::Grid1D(g) = &proc.grid {
            for &x in g.nodes_x() {
                r5_expected_nodes.insert((proc.id.to_string(), proc.sqrt_s.gev(), x.to_bits()));
            }
        }
    }
    assert_eq!(r5_expected_nodes.len(), 420);
    assert_eq!(
        r5_golden_nodes, r5_expected_nodes,
        "golden_values.toml must cover all 420 tabulated r5-2026 nodes"
    );

    // Pinned regression test: all 5 immutable legacy packs keep bit-identical content_sha256
    // across v0.1.0, v0.2.0, and v0.3.0.
    for (pack_id, edition, expected_sha) in [
        (
            "pdg-br",
            "2026",
            "b2fd34f6081679f309f53989f6dda92910822985cbb1bef994666996e22c6a12",
        ),
        (
            "lhc-top",
            "2026.12",
            "2af1bc1005b242b046be8df2ced98cd36797268669953d9798859c5734311c47",
        ),
        (
            "lhc-top-rare",
            "2025.05",
            "919b5750c84e6998f8e2cb02be40b54d910939e1eccd4cf985d487f5dbeb5425",
        ),
        (
            "lhc-higgs-wg",
            "yr4",
            "028f4795c1ced94d8a6ff97886d09b237def4a75917867d0d6eebbf550faa76e",
        ),
        (
            "lhc-higgs-wg",
            "interim-2024",
            "eaac70f7012e58b2994ceeb0289e1ac1a9bb2bff1960d6df9c2bc4bf20d95386",
        ),
    ] {
        let p = reg
            .get_pack(pack_id, edition)
            .unwrap_or_else(|| panic!("missing legacy pack {pack_id}@{edition}"));
        assert_eq!(
            p.content_sha256, expected_sha,
            "legacy immutable pack {pack_id}@{edition} content_sha256 mutated!"
        );
    }

    for row in &gv.golden_param {
        let sqrt_s = SqrtSGeV::from_tev(row.sqrt_s_tev).unwrap();
        let slug = row
            .process
            .split_once(':')
            .map(|(_, s)| s)
            .unwrap_or(&row.process);
        let pinned_query = format!("{}@{}:{slug}", row.pack, row.edition);
        let out = reg.lookup(&pinned_query, sqrt_s, &row.params).unwrap();
        assert_golden_unc_matches(
            &format!(
                "{}@{} ({} TeV, {:?})",
                row.process, row.edition, row.sqrt_s_tev, row.params
            ),
            out.eval.xsec.pb(),
            &out.eval.unc,
            row.printed_unc_down,
            row.printed_unc_up,
            &row.unc_unit,
        );
    }

    let mut checked_z_nunu = false;
    for row in &gb.golden_br {
        let (_, br) = reg.resolve_br(&row.br).unwrap();
        let mut params = BTreeMap::new();
        if let Some(mh) = row.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let (val, unc) = br.evaluate(&params).unwrap();
        assert_golden_unc_matches(
            &format!("{}@{} (m_h={:?})", row.br, row.edition, row.m_h),
            val,
            &unc,
            row.printed_unc_down,
            row.printed_unc_up,
            &row.unc_unit,
        );
        if row.br == "pdg-br:z_to_nunu" {
            assert_eq!(row.printed_unc_down.to_bits(), 0.00055_f64.to_bits());
            assert_eq!(row.printed_unc_up.to_bits(), 0.00055_f64.to_bits());
            let tot = unc.total().unwrap();
            assert!((val * tot.down - 0.00055).abs() < 1e-12);
            assert!((val * tot.up - 0.00055).abs() < 1e-12);
            checked_z_nunu = true;
        }
    }
    assert!(
        checked_z_nunu,
        "pdg-br:z_to_nunu uncertainty must be verified"
    );

    // Verify ggF uses `thu` (`higgs_ggf_thu`) rather than mislabeled `scale` at 13 & 13.6 TeV.
    for e_tev in [13.0, 13.6] {
        let ggf = reg
            .lookup(
                "lhc-higgs-wg:ggf",
                SqrtSGeV::from_tev(e_tev).unwrap(),
                &BTreeMap::from([("m_h".to_string(), 125.09)]),
            )
            .unwrap();
        assert!(ggf.eval.unc.components.contains_key("thu"));
        assert!(!ggf.eval.unc.components.contains_key("scale"));
        assert_eq!(
            ggf.eval.unc.components["thu"].correlation.as_deref(),
            Some("higgs_ggf_thu")
        );
    }
}

#[test]
fn bundled_bibtex_has_no_unescaped_tex_specials() {
    let mut checked = 0usize;
    for bp in hep_xsec_data::ALL_PACKS {
        let pack = Pack::from_toml_str(bp.content, |name| {
            bp.tables.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        })
        .unwrap();
        for (key, src) in &pack.sources {
            let bibtex = src.bibtex.as_deref().unwrap_or_else(|| {
                panic!("{}@{} source '{key}' missing bibtex", bp.id, bp.edition)
            });
            check_bibtex_no_unescaped_tex_specials(bibtex).unwrap_or_else(|e| {
                panic!(
                    "{}@{} source '{key}' failed BibTeX LaTeX hygiene: {e}",
                    bp.id, bp.edition
                )
            });
            checked += 1;
        }
    }
    assert!(checked >= 15);

    // Negative control: unescaped bare `_` / `^` outside math mode must be caught.
    let bad =
        "@article{Bad:2025,\n  title = {Cross section through O(alpha_s^4)},\n  year = {2025}\n}";
    assert!(check_bibtex_no_unescaped_tex_specials(bad).is_err());
}
