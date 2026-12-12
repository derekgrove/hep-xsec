//! # Public Provenance & Zero-Black-Box Audit Suite
//!
//! Designed for physicists and Analysis Review Committee (ARC) referees auditing `hep-xsec`:
//! every number shipped in `hep-xsec-data` is checked offline for:
//!
//! 1. **Open-license purity:** every bundled pack declares an SPDX identifier strictly in
//!    `{"CC-BY-4.0", "CC0-1.0"}` with matching metadata between `BundledPack` and `pack.toml`.
//! 2. **Primary bibliographic traceability:** every `[[source]]` carries a DOI or arXiv ID and
//!    a syntactically balanced BibTeX record (`@article{key,` or `@techreport{key,`) with `title`
//!    and `year`, and every process/BR references a declared source key.
//! 3. **Explicit theory input schemes:** every bundled cross-section process explicitly declares
//!    both `inputs.pdf` and `inputs.m_top` so mixed-scheme analyses trigger `XS016`.
//! 4. **1-to-1 value-as-printed ledger coverage:** 100% of bundled processes and branching ratios
//!    match their primary-paper transcription in `crates/hep-xsec-data/provenance/golden_values.toml`
//!    (`[[golden]]` + `[[golden_param]]`) and `provenance/golden_br.toml` (`[[golden_br]]`)
//!    bit-for-bit (`f64::to_bits()`).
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
use hep_xsec::{build_lock, AnalysisManifest, LockOptions, Pack, PackRegistry, SqrtSGeV};
use serde::Deserialize;

const ALLOWED_LICENSES: &[&str] = &["CC-BY-4.0", "CC0-1.0"];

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
    source_ref: String,
    #[serde(default)]
    doi: Option<String>,
    #[serde(default)]
    arxiv: Option<String>,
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
    source_ref: String,
    #[serde(default)]
    doi: Option<String>,
    #[serde(default)]
    arxiv: Option<String>,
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
    source_ref: String,
    #[serde(default)]
    doi: Option<String>,
    #[serde(default)]
    arxiv: Option<String>,
    table_ref: String,
}

/// Strictly validate a BibTeX record starts with `@article{<key>,` or `@techreport{<key>,`,
/// has balanced braces closing at the end, and contains `title` and `year`.
fn assert_valid_primary_bibtex(pack_label: &str, key: &str, raw: &str) {
    let trimmed = raw.trim();
    let expected_article = format!("@article{{{key},");
    let expected_techrep = format!("@techreport{{{key},");
    assert!(
        trimmed.starts_with(&expected_article) || trimmed.starts_with(&expected_techrep),
        "{pack_label} source '{key}' BibTeX must start with '@article{{{key},' or '@techreport{{{key},'"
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

        // 1. Strict SPDX license policy (`CC-BY-4.0` or `CC0-1.0` only).
        assert!(
            ALLOWED_LICENSES.contains(&bp.license),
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
            ALLOWED_LICENSES.contains(&pack.license.as_str()),
            "{pack_label} declares disallowed pack.toml license '{}'",
            pack.license
        );

        // 2. Every [[source]] must carry DOI or arXiv + complete parseable BibTeX.
        assert!(
            !pack.sources.is_empty(),
            "{pack_label} must declare at least one [[source]]"
        );
        for (key, src) in &pack.sources {
            let has_doi = src.doi.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_arxiv = src.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty());
            assert!(
                has_doi || has_arxiv,
                "{pack_label} source '{key}' must specify a non-empty DOI or arXiv ID"
            );
            let bibtex = src
                .bibtex
                .as_deref()
                .unwrap_or_else(|| panic!("{pack_label} source '{key}' is missing bibtex"));
            assert_valid_primary_bibtex(&pack_label, key, bibtex);
        }

        // 3. Every theory process must explicitly record `inputs.pdf` and `inputs.m_top`
        //    and reference a declared source key.
        for proc in &pack.processes {
            assert!(
                pack.sources.contains_key(&proc.source),
                "{pack_label} process '{}' references unknown source '{}'",
                proc.id,
                proc.source
            );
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
            assert!(
                pack.sources.contains_key(&br.source),
                "{pack_label} BR '{}' references unknown source '{}'",
                br.id,
                br.source
            );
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

    // Parse both provenance ledgers directly from `crates/hep-xsec-data/provenance/`.
    let gv: GoldenValuesFile = toml::from_str(include_str!(
        "../../hep-xsec-data/provenance/golden_values.toml"
    ))
    .expect("golden_values.toml parses cleanly");
    let gb: GoldenBrFile = toml::from_str(include_str!(
        "../../hep-xsec-data/provenance/golden_br.toml"
    ))
    .expect("golden_br.toml parses cleanly");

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
                || row.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty()),
            "golden row {} must record DOI or arXiv",
            row.process
        );

        let sqrt_s = SqrtSGeV::from_tev(row.sqrt_s_tev).unwrap();
        let mut params = BTreeMap::new();
        if let Some(mh) = row.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let out = reg
            .lookup(&row.process, sqrt_s, &params)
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
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
br = ["lhc-higgs-wg:br_h_to_4l"]
generator = { xsec_pb = 0.00645, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TTH_UL18"
dataset = "/ttHJetToNonbb_M125/RunIISummer20UL18/NANOAODSIM"
campaign = "UL18"
sqrt_s_tev = 13.0
process = "lhc-higgs-wg:tth"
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
    // Primary published records must emit real @article / @techreport entries.
    assert!(bib.contains("@article{Czakon:2013goa,"));
    assert!(bib.contains("@article{PDG:2024,"));
    assert!(bib.contains("@article{LHCHXSWG:2016yr4,"));
    assert!(bib.contains("@techreport{LHCHWG:2024interim,"));

    // Test all four Analysis Note LaTeX configurations requested for referees:
    let configs = [
        ("default", LatexOptions::default()),
        (
            "siunitx",
            LatexOptions {
                siunitx: true,
                ..LatexOptions::default()
            },
        ),
        (
            "longtable",
            LatexOptions {
                longtable: true,
                ..LatexOptions::default()
            },
        ),
        (
            "group_by_era",
            LatexOptions {
                group_by: LatexGroupBy::Era,
                siunitx: true,
                longtable: true,
                caption: Some("Run-2 and Run-3 MC cross sections".to_string()),
                ..LatexOptions::default()
            },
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
        &LatexOptions {
            format: LatexTableFormat::Markdown,
            group_by: LatexGroupBy::Era,
            ..LatexOptions::default()
        },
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
        "name,dataset,sqrt_s_tev,xsec_pb,campaign,sigma_pb,br,filter_eff,multiplicity,k_factor,k_ew,unc_down_rel,unc_up_rel,process,order,implied_k,refs"
    );
    assert_eq!(csv_text.lines().count(), 1 + 5);
}
