//! # Public Hall-of-Fame LHC Cross-Section Bug Regression Gallery
//!
//! Every test in this file reproduces a notorious real-world LHC normalization failure mode
//! and verifies that `hep-xsec` refuses or flags it automatically — without fragile dataset
//! name heuristics:
//!
//! 1. **1000x HT-binned typo** (`4729` between `55.15` and `0.8673`): caught by BOTH
//!    zero-migration `check_table_str` (`hep-xsec check`) AND manifest lints `XS008` + `XS011` + `XS013`.
//! 2. **1,647x / 7,994x missing Higgs BR** (`H -> 4l` and `H -> gamgam` bound to inclusive `ggF`
//!    without branching ratio): caught by `XS008 IMPLIED_K_IMPLAUSIBLE`.
//! 3. **2x–10x unmatched MLM/FxFx/CKKW LHE `XSECUP`**: refused as `Deny` (`XS009`), while
//!    unmatched POWHEG LHE passes cleanly.
//! 4. **Double-counted factors** (`br`, `filter_eff`, `multiplicity`, `k_factor`, `k_ew`,
//!    including theory-anchored `ew = "included:multiplicative"`): refused as `Deny` (`XS003`).
//! 5. **Stale override drift (`XS006`) & typo'd unused override (`XS007`)**: refused as `Deny`.
//! 6. **Campaign prefix collisions** (`Summer22` vs `Summer22EE`, `Summer23` vs `Summer23BPix`,
//!    `UL16` vs `UL16APV`): strictly blocked by suffix-guarded `campaign_matches`.
//! 7. **Mixed PDF / `m_top` input schemes (`XS016`)**: detected when combining `lhc-top:ttbar`
//!    (`PDF4LHC21_40_pdfas`, `m_top = 172.5 GeV`) with `lhc-top-rare:ttw` (`NNPDF3.1-luxqed`,
//!    `m_top = 173.2 GeV`).
//! 8. **Asymmetric HH `lnN` non-symmetrization**: `+7.26% / -21.04%` stays exact
//!    `(0.7896, 1.0726)` for CMS Combine and `{"hi": 1.0726, "lo": 0.7896}` for pyhf.
//! 9. **Canonical lock hash immunity (`serde_json/preserve_order`), tamper detection & `diff_locks`
//!    `must_reskim` guard**.
//! 10. **BR closure (`XS012`), dataset partition overlap (`XS014`), unused inline suppression
//!     (`XS018`), and stale pack edition (`XS017`)**.

use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::diff::{diff_locks, DiffFormat};
use hep_xsec::export::{
    export_csv_resolved, export_json, export_json_resolved, export_table, export_table_resolved,
    ExportPayload, LatexOptions,
};
use hep_xsec::import::{campaign_matches, check_table_str, TableFormat};
use hep_xsec::{
    build_lock, AnalysisManifest, AsymRel, CrossSection, GlobPattern, LintLevel, LintRule,
    LockFile, LockOptions, Pack, ProcessGrid, ProcessSumTerm, PyhfNormSys, SqrtSGeV, TheoryUnc,
    TotalRule, UncComponent, XsecError,
};

const QCDB_CSV_FIXTURE: &str = include_str!("fixtures/table_synthetic_qcdb.csv");

// ============================================================================
// Bug 1: 1000x HT-binned typo (4729 between 55.15 and 0.8673)
// ============================================================================

#[test]
fn bug_01_1000x_ht_binned_typo_caught_by_zero_migration_check_and_manifest_lints() {
    // (a) Zero-migration `hep-xsec check` on an existing flat CSV table (no xsec.toml needed!).
    let table_rep = check_table_str(QCDB_CSV_FIXTURE, TableFormat::Auto).unwrap();
    assert!(
        table_rep.findings.iter().any(|f| {
            f.code == "XS013" && f.row.as_deref() == Some("QCDB_HT-1500to2000")
        }),
        "zero-migration check_table_str must flag the 4729 pb spike in QCDB_HT-1500to2000 via XS013"
    );

    // Also confirm a clean minimal 3-row CSV containing ONLY the HT typo triggers XS013 cleanly.
    let minimal_csv = "\
sample,xsec_pb
QCDB_HT-1000to1500,55.15
QCDB_HT-1500to2000,4729
QCDB_HT-2000to9999,0.8673
";
    let min_rep = check_table_str(minimal_csv, TableFormat::Csv).unwrap();
    assert_eq!(min_rep.findings.len(), 1);
    assert_eq!(min_rep.findings[0].code, "XS013");
    assert_eq!(
        min_rep.findings[0].row.as_deref(),
        Some("QCDB_HT-1500to2000")
    );

    // (b) Full manifest lock catches ALL THREE independent signals:
    //     XS008 (implied_k = 1000x), XS011 (SI 1e3 unit-slip detector), XS013 ([[family]] spike).
    let reg = hep_xsec::bundled_registry().unwrap();
    let manifest_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "QCDB_HT-1000to1500"
generator = { xsec_pb = 55.15, source = "genxsec", matching = "none" }

[[sample]]
name = "QCDB_HT-1500to2000"
k_factor = 1000.0
generator = { xsec_pb = 4.729, source = "genxsec", matching = "none" }

[[sample]]
name = "QCDB_HT-2000to9999"
generator = { xsec_pb = 0.8673, source = "genxsec", matching = "none" }

[[family]]
name = "QCDB_HT"
pattern = "QCDB_HT-{lo}to{hi}"
ordered_by = "lo"
expect = "decreasing"
"#;
    let manifest = AnalysisManifest::from_toml_str(manifest_toml).unwrap();
    let res = build_lock(&manifest, &reg, LockOptions::default()).unwrap();

    assert!(
        res.lint_report.has_rule(LintRule::ImpliedKImplausible),
        "1000x typo must trigger XS008 IMPLIED_K_IMPLAUSIBLE"
    );
    assert!(
        res.lint_report.has_rule(LintRule::UnitSanity),
        "1000x ratio must trigger XS011 UNIT_SANITY (1e3 unit-slip detector)"
    );
    assert!(
        res.lint_report.has_rule(LintRule::MonotonicityOutlier),
        "4729 between 55.15 and 0.8673 must trigger XS013 MONOTONICITY_OUTLIER"
    );
}

// ============================================================================
// Bug 2: 1,647x / 7,994x / 441x Missing Higgs Branching Ratio (XS008)
// ============================================================================

#[test]
fn bug_02_missing_higgs_br_caught_by_independent_witness_xs008() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // Missing BR on exclusive H->4l (both classic ~1,647x filter-inclusive and ~7,994x pure 4l)
    // and H->gamgam (~441x): inclusive ggF (52.17 pb) vs exclusive generator witness.
    let broken_manifest = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "GluGluHtoZZto4L_1647x"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 0.031676, source = "genxsec", matching = "none" }

[[sample]]
name = "GluGluHto4L_pure"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 0.00653, source = "genxsec", matching = "none" }

[[sample]]
name = "GluGluHtoGG_missing_br"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 0.1184, source = "genxsec", matching = "none" }
"#;
    let res_bad = build_lock(
        &AnalysisManifest::from_toml_str(broken_manifest).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();

    let xs008_samples: Vec<&str> = res_bad
        .lint_report
        .diagnostics
        .iter()
        .filter(|d| d.code == "XS008")
        .filter_map(|d| d.sample.as_deref())
        .collect();
    assert!(xs008_samples.contains(&"GluGluHtoZZto4L_1647x"));
    assert!(xs008_samples.contains(&"GluGluHto4L_pure"));
    assert!(xs008_samples.contains(&"GluGluHtoGG_missing_br"));

    let ik_1647 = res_bad.lock.payload.samples["GluGluHtoZZto4L_1647x"]
        .implied_k
        .unwrap();
    assert!((ik_1647 - 1647.0).abs() < 1.0);

    // Once the explicit YR4 branching ratios are attached, implied_k ~= 1.0 and XS008 disappears!
    let fixed_manifest = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "GluGluHto4L_fixed"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
br = ["lhc-higgs-wg:br_h_to_4l"]
generator = { xsec_pb = 0.00653, source = "genxsec", matching = "none" }

[[sample]]
name = "GluGluHtoGG_fixed"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
br = ["lhc-higgs-wg:br_h_to_gamgam"]
generator = { xsec_pb = 0.1184, source = "genxsec", matching = "none" }
"#;
    let res_ok = build_lock(
        &AnalysisManifest::from_toml_str(fixed_manifest).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(!res_ok.lint_report.has_rule(LintRule::ImpliedKImplausible));
    assert_eq!(res_ok.lint_report.denied_count(), 0);
}

// ============================================================================
// Bug 3: 2x–10x Unmatched MLM / FxFx / CKKW LHE XSECUP Refused (XS009 Deny)
// ============================================================================

#[test]
fn bug_03_matched_lhe_xsecup_refused_while_unmatched_powheg_lhe_passes() {
    let reg = hep_xsec::bundled_registry().unwrap();

    for scheme in ["mlm", "fxfx", "ckkw"] {
        let toml = format!(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "DYJets_{scheme}_LHE"
generator = {{ xsec_pb = 24000.0, source = "LHE XSECUP", matching = "{scheme}", lhe_level = true }}
"#
        );
        let res = build_lock(
            &AnalysisManifest::from_toml_str(&toml).unwrap(),
            &reg,
            LockOptions::default(),
        )
        .unwrap();
        assert!(res.lint_report.has_rule(LintRule::RawLheNormalization));
        let diag = res
            .lint_report
            .diagnostics
            .iter()
            .find(|d| d.code == "XS009")
            .unwrap();
        assert_eq!(
            diag.level,
            LintLevel::Deny,
            "XS009 must be hard Deny for matching={scheme} with lhe_level=true"
        );
    }

    // Unmatched POWHEG LHE (`matching = "none"`) passes XS009 cleanly!
    let powheg_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_POWHEG_LHE"
generator = { xsec_pb = 97.54, source = "LHE XSECUP", matching = "none", lhe_level = true }
"#;
    let res_ok = build_lock(
        &AnalysisManifest::from_toml_str(powheg_toml).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(!res_ok.lint_report.has_rule(LintRule::RawLheNormalization));
    assert_eq!(res_ok.lint_report.denied_count(), 0);
}

// ============================================================================
// Bug 4: Double-Counted Factors Matrix (XS003 Deny)
// ============================================================================

#[test]
fn bug_04_double_counted_factors_refused_across_generator_and_theory_anchors() {
    let reg = hep_xsec::bundled_registry().unwrap();

    let gen_cases = [
        (
            "double_br",
            r#"includes = ["br:W->lnu"]"#,
            r#"br = ["pdg-br:w_to_lnu"]"#,
        ),
        (
            "double_filter",
            r#"includes = ["filter_eff"]"#,
            r#"filter_eff = 0.42"#,
        ),
        (
            "double_mult",
            r#"includes = ["multiplicity"]"#,
            r#"multiplicity = 2.0"#,
        ),
        (
            "double_k",
            r#"includes = ["k_factor"]"#,
            r#"k_factor = 1.15"#,
        ),
        ("double_ew", r#"includes = ["ew"]"#, r#"k_ew = 0.96"#),
    ];

    for (name, inc_spec, user_factor) in gen_cases {
        let toml = format!(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "{name}"
{user_factor}
generator = {{ xsec_pb = 50.0, source = "genxsec", matching = "none", {inc_spec} }}
"#
        );
        let res = build_lock(
            &AnalysisManifest::from_toml_str(&toml).unwrap(),
            &reg,
            LockOptions::default(),
        )
        .unwrap();
        assert!(
            res.lint_report.has_rule(LintRule::DoubleCountedFactor),
            "case '{name}' must fire XS003"
        );
        assert_eq!(res.lint_report.denied_count(), 1);
    }

    // Theory-anchored process with `ew = "included:multiplicative"` (ggF) + user `k_ew` -> XS003 Deny!
    // Theory-anchored process with `ew = "included:additive"` (tttt) + user `k_ew` -> XS003 Deny!
    // Theory-anchored process + user `k_factor` -> XS003 Deny (k is derived, never applied)!
    let theory_cases = [
        (
            "ggf_double_ew_mult",
            r#"process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
k_ew = 1.05
generator = { xsec_pb = 52.17, source = "genxsec", matching = "none" }"#,
        ),
        (
            "tttt_double_ew_add",
            r#"process = "lhc-top-rare:tttt"
k_ew = 0.98
generator = { xsec_pb = 0.012, source = "genxsec", matching = "none" }"#,
        ),
        (
            "ttbar_theory_plus_k",
            r#"process = "lhc-top:ttbar"
k_factor = 1.12
generator = { xsec_pb = 923.6, source = "genxsec", matching = "none" }"#,
        ),
    ];

    for (name, body) in theory_cases {
        let toml = format!(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "{name}"
{body}
"#
        );
        let res = build_lock(
            &AnalysisManifest::from_toml_str(&toml).unwrap(),
            &reg,
            LockOptions::default(),
        )
        .unwrap();
        assert!(
            res.lint_report.has_rule(LintRule::DoubleCountedFactor),
            "theory double-count case '{name}' must fire XS003 Deny"
        );
        assert!(res.lint_report.denied_count() >= 1);
    }
}

// ============================================================================
// Bug 5: Stale Override `expect` Drift (XS006) & Typo'd Unused Override (XS007)
// ============================================================================

#[test]
fn bug_05_stale_override_drift_and_unused_override_refused() {
    let reg = hep_xsec::bundled_registry().unwrap();

    let toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_Dilep"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[override]]
sample = "TT_Dilep"
set    = { xsec_pb = 98.5 }
expect = { xsec_pb = 88.2 }
reason = "Stale Run-2 expect value left behind after Run-3 upgrade"
source = "AN-2026-001"

[[override]]
sample = "TT_Dilep_Typo"
set    = { xsec_pb = 98.5 }
reason = "Typo in sample name must never silently no-op"
source = "AN-2026-001"
"#;
    let res = build_lock(
        &AnalysisManifest::from_toml_str(toml).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(res.lint_report.has_rule(LintRule::OverrideBaseDrift));
    assert!(res.lint_report.has_rule(LintRule::UnusedOverride));
    assert_eq!(res.lint_report.denied_count(), 2);
}

// ============================================================================
// Bug 6: Campaign Prefix Collisions (`Summer22` != `Summer22EE`, etc.)
// ============================================================================

#[test]
fn bug_06_campaign_prefix_collisions_strictly_blocked() {
    // Classic CMS era prefix traps:
    assert!(campaign_matches("Run3Summer22", "Summer22"));
    assert!(campaign_matches("Run3Summer22_NanoAODv12", "Summer22"));
    assert!(!campaign_matches("Summer22EE", "Summer22"));
    assert!(!campaign_matches("Run3Summer22EE_NanoAODv12", "Summer22"));
    assert!(campaign_matches("Run3Summer22EE_NanoAODv12", "Summer22EE"));

    assert!(campaign_matches("Run3Summer23", "Summer23"));
    assert!(!campaign_matches("Summer23BPix", "Summer23"));
    assert!(!campaign_matches("Run3Summer23BPix_NanoAODv12", "Summer23"));
    assert!(campaign_matches(
        "Run3Summer23BPix_NanoAODv12",
        "Summer23BPix"
    ));

    assert!(campaign_matches("RunIISummer20UL16", "UL16"));
    assert!(!campaign_matches("UL16APV", "UL16"));
    assert!(!campaign_matches("RunIISummer20UL16APV_NanoAODv9", "UL16"));
    assert!(campaign_matches(
        "RunIISummer20UL16APV_NanoAODv9",
        "UL16APV"
    ));
}

// ============================================================================
// Bug 7: Mixed PDF / `m_top` Input Schemes (XS016)
// ============================================================================

#[test]
fn bug_07_mixed_pdf_and_mtop_input_schemes_detected_by_xs016() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // Combining lhc-top:ttbar (PDF4LHC21_40_pdfas, m_top=172.5 GeV) with
    // lhc-top-rare:ttw (NNPDF3.1-luxqed, m_top=173.2 GeV) at 13.0 TeV MUST trigger XS016!
    let mixed_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0

[[sample]]
name = "TTbar_13TeV"
process = "lhc-top:ttbar"
generator = { xsec_pb = 833.9, source = "genxsec", matching = "none" }

[[sample]]
name = "TTW_13TeV"
process = "lhc-top-rare:ttw"
generator = { xsec_pb = 0.7453, source = "genxsec", matching = "none" }
"#;
    let res_mixed = build_lock(
        &AnalysisManifest::from_toml_str(mixed_toml).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(res_mixed.lint_report.has_rule(LintRule::MixedInputScheme));
    let diag = res_mixed
        .lint_report
        .diagnostics
        .iter()
        .find(|d| d.code == "XS016")
        .unwrap();
    assert_eq!(diag.level, LintLevel::Info);
    assert!(diag.message.contains("PDF4LHC21_40_pdfas"));
    assert!(diag.message.contains("NNPDF3.1-luxqed"));
    assert!(diag.message.contains("172500"));
    assert!(diag.message.contains("173200"));

    // Consistent scheme (ttbar + single_top_tchan + ttz, all PDF4LHC21 & m_top=172.5) is clean!
    let clean_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0

[[sample]]
name = "TTbar_13TeV"
process = "lhc-top:ttbar"
generator = { xsec_pb = 833.9, source = "genxsec", matching = "none" }

[[sample]]
name = "ST_tchan_13TeV"
process = "lhc-top:single_top_tchan"
generator = { xsec_pb = 214.2, source = "genxsec", matching = "none" }

[[sample]]
name = "TTZ_13TeV"
process = "lhc-top:ttz"
generator = { xsec_pb = 0.86227, source = "genxsec", matching = "none" }
"#;
    let res_clean = build_lock(
        &AnalysisManifest::from_toml_str(clean_toml).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(!res_clean.lint_report.has_rule(LintRule::MixedInputScheme));
}

// ============================================================================
// Bug 8: Asymmetric HH `lnN` Non-Symmetrization (Combine & pyhf)
// ============================================================================

#[test]
fn bug_08_asymmetric_hh_lnn_never_symmetrized_in_combine_or_pyhf() {
    // LHCHWG ggF HH linear combination: scale (+2.26% / -5.04%) + m_top (+5.00% / -16.00%)
    // => total = +7.26% / -21.04%. Symmetrizing this loses the dominant -21% top-mass scheme tail!
    let hh_unc = TheoryUnc::new(
        TotalRule::Linear,
        None,
        BTreeMap::from([
            (
                "scale".to_string(),
                UncComponent::new(0.0504, 0.0226, None).unwrap(),
            ),
            (
                "m_top".to_string(),
                UncComponent::new(0.1600, 0.0500, None).unwrap(),
            ),
        ]),
    )
    .unwrap();

    let tot = hh_unc.total().unwrap();
    assert!((tot.up - 0.0726).abs() < 1e-12);
    assert!((tot.down - 0.2104).abs() < 1e-12);

    // CMS Combine asymmetric lnN pair: (kappa_down, kappa_up) = (0.7896, 1.0726).
    let (k_dn, k_up) = hh_unc.to_combine_lnn().unwrap();
    assert!((k_dn - 0.7896).abs() < 1e-12);
    assert!((k_up - 1.0726).abs() < 1e-12);
    assert!(
        (k_dn - (2.0 - k_up)).abs() > 0.10,
        "must NOT be symmetrized"
    );

    // pyhf normsys payload: {"hi": 1.0726, "lo": 0.7896}.
    let pyhf: PyhfNormSys = hh_unc.to_pyhf_normsys().unwrap();
    assert!((pyhf.hi - 1.0726).abs() < 1e-12);
    assert!((pyhf.lo - 0.7896).abs() < 1e-12);
}

// ============================================================================
// Bug 9: Canonical Hash Immunity (`preserve_order`), Tamper Detection & `must_reskim`
// ============================================================================

#[test]
fn bug_09_canonical_hash_immunity_tamper_detection_and_diff_must_reskim() {
    let reg = hep_xsec::bundled_registry().unwrap();

    let manifest_v1 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "ggH_Interf"
generator = { xsec_pb = 0.05, signed = true, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();

    // Reversed declaration order MUST yield bit-identical canonical JSON and SHA-256 even when
    // compiled with `--features test-preserve-order` (`serde_json/preserve_order`)!
    let manifest_v1_rev = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggH_Interf"
generator = { xsec_pb = 0.05, signed = true, source = "genxsec", matching = "none" }

[[sample]]
name = "TT_2L"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();

    let lock_a = build_lock(&manifest_v1, &reg, LockOptions::default())
        .unwrap()
        .lock;
    let lock_b = build_lock(&manifest_v1_rev, &reg, LockOptions::default())
        .unwrap()
        .lock;

    let canon_a = lock_a.to_canonical_json().unwrap();
    let canon_b = lock_b.to_canonical_json().unwrap();
    assert_eq!(canon_a, canon_b);
    assert_eq!(lock_a.lock_sha256, lock_b.lock_sha256);

    // Any silent edit to the lockfile breaks SHA-256 verification loudly.
    let tampered = canon_a.replace("0.05", "0.06");
    assert!(matches!(
        LockFile::from_json_str(&tampered),
        Err(XsecError::InvalidLock(_))
    ));

    // Sign flip (+0.05 pb -> -0.05 pb) in `diff_locks` MUST flag `must_reskim = true`!
    let manifest_v2 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "ggH_Interf"
generator = { xsec_pb = -0.05, signed = true, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let lock_v2 = build_lock(&manifest_v2, &reg, LockOptions::default())
        .unwrap()
        .lock;

    let diff = diff_locks(&lock_a, &lock_v2);
    assert!(diff.any_must_reskim);
    let interf_diff = diff
        .samples
        .iter()
        .find(|s| s.name == "ggH_Interf")
        .unwrap();
    assert!(interf_diff.must_reskim);
    assert!(diff
        .format(DiffFormat::Text)
        .unwrap()
        .contains("MUST RESKIM"));
}

// ============================================================================
// Bug 10: BR Closure (XS012), Partition Overlap (XS014), Unused Suppression (XS018), Stale Pack (XS017)
// ============================================================================

#[test]
fn bug_10_br_closure_partition_overlap_unused_suppression_and_stale_pack_edition() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // Combined manifest triggering all four audit checks cleanly:
    // - XS012: two exclusive ttbar channels whose BRs sum to 1.35 > 1.005 (over-counted hadronic + semilep)
    // - XS014: two samples claiming identical (partition = "DY_HT", region = "HT_100_200")
    // - XS018: an inline allow_lints suppression for XS008 on a clean sample where XS008 never fires
    // - XS017: using lhc-higgs-wg@interim-2024 which declares superseded_by = "lhc-higgs-wg@r5-2026"
    let manifest_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_Semilep_Overcounted"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_qq"]
generator = { xsec_pb = 622.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TT_Had_Overcounted"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_qq"]
generator = { xsec_pb = 622.0, source = "genxsec", matching = "none" }

[[sample]]
name = "DY_HT100to200_A"
partition = "DY_HT"
region = "HT_100_200"
generator = { xsec_pb = 147.4, source = "genxsec", matching = "mlm", includes = ["matching"] }

[[sample]]
name = "DY_HT100to200_B"
partition = "DY_HT"
region = "HT_100_200"
generator = { xsec_pb = 147.4, source = "genxsec", matching = "mlm", includes = ["matching"] }

[[sample]]
name = "ggF_Clean_With_Stale_Suppression"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.17, source = "genxsec", matching = "none" }
allow_lints = [
  { rule = "XS008", reason = "Leftover suppression after fixing missing BR" }
]
"#;

    let res = build_lock(
        &AnalysisManifest::from_toml_str(manifest_toml).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();

    assert!(
        res.lint_report.has_rule(LintRule::BrClosure),
        "exclusive ttbar BR sum ~1.348 > 1.005 must trigger XS012 BR_CLOSURE"
    );
    assert!(
        res.lint_report
            .has_rule(LintRule::DatasetOverlapDoubleCount),
        "duplicate (partition, region) must trigger XS014 DATASET_OVERLAP_DOUBLE_COUNT"
    );
    assert!(
        res.lint_report.has_rule(LintRule::UnusedSuppression),
        "unconsumed allow_lints entry must trigger XS018 UNUSED_SUPPRESSION"
    );
    assert!(
        res.lint_report.has_rule(LintRule::StalePackEdition),
        "superseded lhc-higgs-wg@interim-2024 must trigger XS017 STALE_PACK_EDITION"
    );
}

// ============================================================================
// Bug 11 [P-B1]: `product_independent` preserves Given/Linear/Envelope + BR^2 linear self-correlation
// ============================================================================

#[test]
fn bug_11_product_independent_preserves_given_linear_envelope_and_br_squared_self_correlation() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();
    let mh125 = BTreeMap::from([("m_h".to_string(), 125.0)]);

    // (a) bbH (YR4 TotalRule::Given, ~24% down / ~20% up, empty components) x br_h_to_bb (components):
    // MUST preserve bbH's ~24% uncertainty rather than silently dropping it!
    let bbh = reg.lookup("lhc-higgs-wg@yr4:bbh", e13, &mh125).unwrap();
    let (_, br_bb_rec) = reg.resolve_br("lhc-higgs-wg:br_h_to_bb").unwrap();
    let (_, br_bb_unc) = br_bb_rec.evaluate(&mh125).unwrap();

    let prod_bbh = TheoryUnc::product_independent(&[&bbh.eval.unc, &br_bb_unc]).unwrap();
    let bbh_tot = bbh.eval.unc.total().unwrap();
    let br_bb_tot = br_bb_unc.total().unwrap();
    let got_tot = prod_bbh.total().unwrap();
    let exp_dn = libm::sqrt(bbh_tot.down * bbh_tot.down + br_bb_tot.down * br_bb_tot.down);
    let exp_up = libm::sqrt(bbh_tot.up * bbh_tot.up + br_bb_tot.up * br_bb_tot.up);
    assert!(
        (got_tot.down - exp_dn).abs() < 1e-12,
        "bbH x BR(H->bb) down unc dropped: got {}, expected {exp_dn}",
        got_tot.down
    );
    assert!(
        (got_tot.up - exp_up).abs() < 1e-12,
        "bbH x BR(H->bb) up unc dropped: got {}, expected {exp_up}",
        got_tot.up
    );
    assert!(got_tot.down > 0.23, "bbH 24% error must be preserved");
    assert!(!prod_bbh.components.is_empty());

    // (b) ggF x br_h_to_4l (TotalRule::Given, 2.18%): MUST include the 2.18% BR error!
    let ggf = reg.lookup("lhc-higgs-wg:ggf", e13p6, &mh125).unwrap();
    let (_, br_4l_rec) = reg.resolve_br("lhc-higgs-wg:br_h_to_4l").unwrap();
    let (_, br_4l_unc) = br_4l_rec.evaluate(&mh125).unwrap();
    let prod_4l = TheoryUnc::product_independent(&[&ggf.eval.unc, &br_4l_unc]).unwrap();
    let ggf_tot = ggf.eval.unc.total().unwrap();
    let br_4l_tot = br_4l_unc.total().unwrap();
    assert!(
        (prod_4l.total().unwrap().down
            - libm::sqrt(ggf_tot.down * ggf_tot.down + br_4l_tot.down * br_4l_tot.down))
        .abs()
            < 1e-12
    );

    // (c) Linear (HH -21.04% / +7.26%) x Quadrature factor: MUST NOT shrink Linear to Quadrature!
    let hh_linear = TheoryUnc::new(
        TotalRule::Linear,
        None,
        BTreeMap::from([
            (
                "scale".into(),
                UncComponent::new(0.0504, 0.0226, None).unwrap(),
            ),
            (
                "m_top".into(),
                UncComponent::new(0.1600, 0.0500, None).unwrap(),
            ),
        ]),
    )
    .unwrap();
    let prod_hh = TheoryUnc::product_independent(&[&hh_linear, &br_bb_unc]).unwrap();
    let exp_hh_dn = libm::sqrt(0.2104 * 0.2104 + br_bb_tot.down * br_bb_tot.down);
    assert!((prod_hh.total().unwrap().down - exp_hh_dn).abs() < 1e-12);

    // (d) Envelope x Quadrature preserves Envelope max!
    let env_unc = TheoryUnc::new(
        TotalRule::Envelope,
        None,
        BTreeMap::from([
            ("a".into(), UncComponent::new(0.10, 0.08, None).unwrap()),
            ("b".into(), UncComponent::new(0.06, 0.05, None).unwrap()),
        ]),
    )
    .unwrap();
    let prod_env = TheoryUnc::product_independent(&[&env_unc, &br_bb_unc]).unwrap();
    assert!(
        (prod_env.total().unwrap().down
            - libm::sqrt(0.10 * 0.10 + br_bb_tot.down * br_bb_tot.down))
        .abs()
            < 1e-12
    );

    // (e) Repeated identical BR (`br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]` for BR^2):
    // 100% self-correlated -> relative BR uncertainty scales LINEARLY by 2x (NOT sqrt(2))!
    let ttbar = reg
        .lookup("lhc-top:ttbar", e13p6, &BTreeMap::new())
        .unwrap();
    let (_, w_lnu_rec) = reg.resolve_br("pdg-br:w_to_lnu").unwrap();
    let (_, w_lnu_unc) = w_lnu_rec.evaluate(&BTreeMap::new()).unwrap();
    let tt_tot = ttbar.eval.unc.total().unwrap();
    let w_tot = w_lnu_unc.total().unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_2L2Nu"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let locked = build_lock(&manifest, &reg, LockOptions::default())
        .unwrap()
        .lock;
    let locked_tot = locked.payload.samples["TT_2L2Nu"]
        .unc
        .as_ref()
        .unwrap()
        .total()
        .unwrap();
    let exp_2x_dn = libm::sqrt(tt_tot.down * tt_tot.down + (2.0 * w_tot.down).powi(2));
    let exp_2x_up = libm::sqrt(tt_tot.up * tt_tot.up + (2.0 * w_tot.up).powi(2));
    assert!((locked_tot.down - exp_2x_dn).abs() < 1e-12);
    assert!((locked_tot.up - exp_2x_up).abs() < 1e-12);

    // scale_linear rejects negative / NaN factors cleanly.
    assert!(w_lnu_unc.scale_linear(-1.0).is_err());
    assert!(w_lnu_unc.scale_linear(f64::NAN).is_err());
}

// ============================================================================
// Bug 12 [P-B2]: `sum_processes` handles single-top (`pdf_alphas` + `pdf`), `Given`, & mixed rules
// ============================================================================

#[test]
fn bug_12_sum_processes_handles_single_top_pdf_coalescing_given_and_mixed_rules() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();

    // (a) Bundled single-top t-chan + s-chan + tW: `pdf_alphas` + `pdf` both tagged `pdf4lhc21`
    // MUST coalesce into `pdf_alphas` without crashing `validate()` and correlate linearly!
    let tchan = reg
        .lookup("lhc-top:single_top_tchan", e13p6, &BTreeMap::new())
        .unwrap();
    let schan = reg
        .lookup("lhc-top:single_top_schan", e13p6, &BTreeMap::new())
        .unwrap();
    let tw = reg
        .lookup("lhc-top:single_top_tw", e13p6, &BTreeMap::new())
        .unwrap();

    let (st_sum, st_unc) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: &tchan.pack.id,
                xsec: tchan.eval.xsec,
                unc: &tchan.eval.unc,
            },
            ProcessSumTerm {
                pack_id: &schan.pack.id,
                xsec: schan.eval.xsec,
                unc: &schan.eval.unc,
            },
            ProcessSumTerm {
                pack_id: &tw.pack.id,
                xsec: tw.eval.xsec,
                unc: &tw.eval.unc,
            },
        ],
        &BTreeSet::new(),
    )
    .expect("single-top t+s+tW sum must never fail validation");
    assert!(st_unc.components.contains_key("pdf_alphas"));
    assert!(!st_unc.components.contains_key("pdf"));
    assert_eq!(
        st_unc.components["pdf_alphas"].correlation.as_deref(),
        Some("pdf4lhc21")
    );
    let expected_pdf_dn = (tchan.eval.xsec.pb() * tchan.eval.unc.components["pdf_alphas"].down
        + schan.eval.xsec.pb() * schan.eval.unc.components["pdf"].down
        + tw.eval.xsec.pb() * tw.eval.unc.components["pdf_alphas"].down)
        / st_sum.pb();
    assert!((st_unc.components["pdf_alphas"].down - expected_pdf_dn).abs() < 1e-12);

    // (b) `ggf + bbh` at 13.0 TeV (YR4): empty-component `TotalRule::Given` (`bbh`) is NOT zeroed!
    let mh125 = BTreeMap::from([("m_h".to_string(), 125.0)]);
    let ggf = reg.lookup("lhc-higgs-wg@yr4:ggf", e13, &mh125).unwrap();
    let bbh = reg.lookup("lhc-higgs-wg@yr4:bbh", e13, &mh125).unwrap();
    let (h_sum, h_unc) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: &ggf.pack.id,
                xsec: ggf.eval.xsec,
                unc: &ggf.eval.unc,
            },
            ProcessSumTerm {
                pack_id: &bbh.pack.id,
                xsec: bbh.eval.xsec,
                unc: &bbh.eval.unc,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    assert!(h_unc.components.contains_key("total"));
    let exp_bbh_contrib = bbh.eval.xsec.pb() * bbh.eval.unc.total().unwrap().down / h_sum.pb();
    assert!((h_unc.components["total"].down - exp_bbh_contrib).abs() < 1e-12);

    // Cross-pack sum of empty-component Given terms MUST enforce cross-pack check on `"total"`!
    let g_only = TheoryUnc::new(
        TotalRule::Given,
        Some(AsymRel::symmetric(0.10).unwrap()),
        BTreeMap::new(),
    )
    .unwrap();
    let cross_given = [
        ProcessSumTerm {
            pack_id: "pack-a",
            xsec: CrossSection::from_pb(10.0).unwrap(),
            unc: &g_only,
        },
        ProcessSumTerm {
            pack_id: "pack-b",
            xsec: CrossSection::from_pb(10.0).unwrap(),
            unc: &g_only,
        },
    ];
    assert!(matches!(
        TheoryUnc::sum_processes(&cross_given, &BTreeSet::new()),
        Err(XsecError::UncorrelatedCrossPackSum { ref component, .. }) if component == "total"
    ));
    let (_, declared_ok) =
        TheoryUnc::sum_processes(&cross_given, &BTreeSet::from(["total".to_string()])).unwrap();
    assert!((declared_ok.total().unwrap().down - (0.10 / libm::sqrt(2.0))).abs() < 1e-12);

    // (c) Mixed Linear (HH) + Quadrature preserves Linear total (never shrinks to Quadrature)!
    let hh_linear = TheoryUnc::new(
        TotalRule::Linear,
        None,
        BTreeMap::from([
            (
                "scale".into(),
                UncComponent::new(0.0504, 0.0226, None).unwrap(),
            ),
            (
                "m_top".into(),
                UncComponent::new(0.1600, 0.0500, None).unwrap(),
            ),
        ]),
    )
    .unwrap();
    let vbf_quad = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([("pdf".into(), UncComponent::new(0.021, 0.021, None).unwrap())]),
    )
    .unwrap();
    let (_, mix_unc) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: "higgs",
                xsec: CrossSection::from_pb(0.03105).unwrap(),
                unc: &hh_linear,
            },
            ProcessSumTerm {
                pack_id: "higgs",
                xsec: CrossSection::from_pb(0.001726).unwrap(),
                unc: &vbf_quad,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    let exp_mix_dn = libm::sqrt((0.03105 * 0.2104_f64).powi(2) + (0.001726 * 0.021_f64).powi(2))
        / (0.03105 + 0.001726);
    assert!((mix_unc.total().unwrap().down - exp_mix_dn).abs() < 1e-12);
}

// ============================================================================
// Bug 13 [R-B1, R-B2]: Off-node recipe export, override preservation, zero transcendentals,
// and deterministic `suppressed_lints` ordering
// ============================================================================

#[test]
fn bug_13_off_node_deferred_recipe_override_and_zero_transcendentals_in_lock() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // (a) Off-node ggF (m_h=125.045) with BR + filter_eff, off-node override, CMS m_h=125.38
    //     (exact ggF + off-node BR!), and generator-anchored sample with off-node BR!
    let manifest_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggF_gamgam_offnode"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
br = ["lhc-higgs-wg:br_h_to_gamgam"]
filter_eff = 0.5
generator = { xsec_pb = 0.059, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_offnode_overridden"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
generator = { xsec_pb = 99.0, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_4l_cms_125p38"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.38 }
br = ["lhc-higgs-wg:br_h_to_4l"]
generator = { xsec_pb = 0.00667, source = "genxsec", matching = "none" }

[[sample]]
name = "Gen_Hto4l_offnode_br"
params = { m_h = 125.38 }
br = ["lhc-higgs-wg:br_h_to_4l"]
filter_eff = 0.8
k_factor = 1.1
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none", includes = ["matching"] }

[[override]]
sample = "ggF_offnode_overridden"
set = { xsec_pb = 99.0 }
reason = "Explicit off-node override test"
source = "AN-2026-002"
"#;

    let manifest = AnalysisManifest::from_toml_str(manifest_toml).unwrap();
    let res = build_lock(&manifest, &reg, LockOptions::default()).unwrap();
    assert_eq!(res.lint_report.denied_count(), 0);
    let samples = &res.lock.payload.samples;

    // 1. Off-node ggF x BR x filter_eff: zero transcendentals in lock (`xsec_pb = None`, `unc = None`),
    //    `deferred_recipe` persisted!
    let s_gg = &samples["ggF_gamgam_offnode"];
    assert!(!s_gg.exact_node);
    assert!(s_gg.xsec_pb.is_none());
    assert!(s_gg.factors.is_none());
    assert!(s_gg.implied_k.is_none());
    assert!(s_gg.unc.is_none());
    assert!(s_gg.deferred_recipe.is_some());

    // 2. Override on off-node sample: materialized as exact literal `99.0 pb` with zero transcendentals!
    let s_ov = &samples["ggF_offnode_overridden"];
    assert!(s_ov.overridden);
    assert!(s_ov.exact_node);
    assert_eq!(s_ov.xsec_pb, Some(99.0));
    assert!(s_ov.factors.is_none());
    assert!(s_ov.unc.is_none());
    assert!(s_ov.deferred_recipe.is_none());

    // 3. CMS m_h=125.38: ggF is exact in interim-2024, but br_h_to_4l is off-node in yr4 ->
    //    MUST set exact_node = false so zero libm::exp floats enter xsec-lock/0!
    let s_cms = &samples["ggF_4l_cms_125p38"];
    assert!(!s_cms.exact_node);
    assert!(s_cms.xsec_pb.is_none());
    assert!(s_cms.unc.is_none());
    assert!(s_cms.deferred_recipe.is_some());

    // 4. Generator-anchored sample with off-node BR: also exact_node = false, preserves `m_h` param!
    let s_gen = &samples["Gen_Hto4l_offnode_br"];
    assert!(!s_gen.exact_node);
    assert!(s_gen.xsec_pb.is_none());
    assert_eq!(s_gen.params.get("m_h"), Some(&125.38));
    assert!(s_gen.deferred_recipe.is_some());

    // Resolved JSON export reconstructs EVERY sample accurately (never 52 pb instead of 0.059 pb!).
    let exp_json = export_json_resolved(&res.lock, &reg).unwrap();
    let payload: ExportPayload = serde_json::from_str(&exp_json).unwrap();
    assert_eq!(payload.samples.len(), 4);
    let by_name: BTreeMap<&str, _> = payload
        .samples
        .iter()
        .map(|r| (r.name.as_str(), r))
        .collect();

    let r_gg = by_name["ggF_gamgam_offnode"];
    assert!(
        (r_gg.xsec_pb - 0.0592).abs() < 0.002,
        "expected ~0.0592 pb for ggF*BR(gamgam)*0.5, got {}",
        r_gg.xsec_pb
    );
    assert!((r_gg.implied_k.unwrap() - 1.0).abs() < 0.05);
    let f_gg = r_gg.factors.as_ref().unwrap();
    assert!((f_gg.sigma_pb - 52.20).abs() < 0.05);
    assert!((f_gg.br - 0.00227).abs() < 1e-4);
    assert!((f_gg.filter_eff - 0.5).abs() < 1e-12);
    assert!(r_gg.unc_down_rel.unwrap() > 0.05);

    let r_ov = by_name["ggF_offnode_overridden"];
    assert_eq!(r_ov.xsec_pb, 99.0);
    // Unresolved export_json ALSO preserves the override!
    let exact_payload: ExportPayload =
        serde_json::from_str(&export_json(&res.lock).unwrap()).unwrap();
    assert_eq!(exact_payload.samples.len(), 1);
    assert_eq!(exact_payload.samples[0].xsec_pb, 99.0);

    let r_cms = by_name["ggF_4l_cms_125p38"];
    assert!((r_cms.xsec_pb - 0.00667).abs() < 1e-4);

    let r_gen = by_name["Gen_Hto4l_offnode_br"];
    let (_, br_4l_rec) = reg.resolve_br("lhc-higgs-wg:br_h_to_4l").unwrap();
    let (br_4l_val, _) = br_4l_rec
        .evaluate(&BTreeMap::from([("m_h".into(), 125.38)]))
        .unwrap();
    assert!((r_gen.xsec_pb - (52.0 * br_4l_val * 0.8 * 1.1)).abs() < 1e-12);

    // CSV & LaTeX resolved exports also include the resolved values and override.
    let csv = export_csv_resolved(&res.lock, &reg).unwrap();
    assert_eq!(csv.lines().count(), 1 + 4);
    let tex = export_table_resolved(&res.lock, Some(&reg), &LatexOptions::default()).unwrap();
    assert!(tex.contains("BR") && tex.contains("Filter eff."));
    assert!(tex.contains("$99$"));
    // B2: without a PackRegistry, a lockfile containing deferred off-node samples MUST error.
    assert!(matches!(
        export_table(&res.lock, &LatexOptions::default()),
        Err(XsecError::InvalidLock(_))
    ));

    // (b) Swapping declaration order of samples with `allow_lints` MUST produce bit-identical lock_sha256!
    let sup_a = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Alpha"
process = "lhc-top:ttbar"
allow_lints = [{ rule = "XS010", reason = "No witness A" }]
[[sample]]
name = "Beta"
process = "lhc-top:ttbar"
allow_lints = [{ rule = "XS010", reason = "No witness B" }]
"#,
    )
    .unwrap();
    let sup_b = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Beta"
process = "lhc-top:ttbar"
allow_lints = [{ rule = "XS010", reason = "No witness B" }]
[[sample]]
name = "Alpha"
process = "lhc-top:ttbar"
allow_lints = [{ rule = "XS010", reason = "No witness A" }]
"#,
    )
    .unwrap();
    let lock_sup_a = build_lock(&sup_a, &reg, LockOptions::default())
        .unwrap()
        .lock;
    let lock_sup_b = build_lock(&sup_b, &reg, LockOptions::default())
        .unwrap()
        .lock;
    assert_eq!(lock_sup_a.lock_sha256, lock_sup_b.lock_sha256);
    assert_eq!(
        lock_sup_a.to_canonical_json().unwrap(),
        lock_sup_b.to_canonical_json().unwrap()
    );
    assert_eq!(lock_sup_a.payload.suppressed_lints[0].sample, "Alpha");
    assert_eq!(lock_sup_a.payload.suppressed_lints[1].sample, "Beta");
}

// ============================================================================
// Bug 14 [R-M1, R-M2, R-M4, R-M7, R-m1..m4]: Manifest/Lock/Pack/Glob hardening
// ============================================================================

#[test]
fn bug_14_multi_campaign_xs012_pack_validation_deny_unknown_fields_and_edge_guards() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // (a) [R-M2] Multi-campaign Run 3 (Summer22 + Summer22EE) exclusive ttbar MUST NOT false-fire XS012
    //     or XS019 (all bundled entries carry complete provenance locators)!
    let multi_camp = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
packs = ["lhc-top@2026.12", "pdg-br"]
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTtoLNu2Q_22"
campaign = "Summer22"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_qq"]
multiplicity = 2.0
generator = { xsec_pb = 405.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TTto4Q_22"
campaign = "Summer22"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_qq", "pdg-br:w_to_qq"]
generator = { xsec_pb = 419.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TTtoLNu2Q_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_qq"]
multiplicity = 2.0
generator = { xsec_pb = 405.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TTto4Q_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_qq", "pdg-br:w_to_qq"]
generator = { xsec_pb = 419.0, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let res_mc = build_lock(&multi_camp, &reg, LockOptions::new().with_strict(true)).unwrap();
    assert!(!res_mc.lint_report.has_rule(LintRule::BrClosure));
    assert_eq!(res_mc.lint_report.denied_count(), 0);

    // (b) [R-M1] Unknown pack in `manifest.packs` MUST fail loudly!
    let missing_pack = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
packs = ["nonexistent@9999"]
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
generator = { xsec_pb = 1.0, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let err = build_lock(&missing_pack, &reg, LockOptions::default()).unwrap_err();
    assert!(matches!(err, XsecError::InvalidAnalysis(ref msg) if msg.contains("nonexistent@9999")));

    // (c) [R-M4] Injecting an unknown JSON key inside `payload` MUST be rejected by `LockFile::from_json_str`!
    let canon = res_mc.lock.to_canonical_json().unwrap();
    let injected = canon.replacen("\"payload\":{", "\"payload\":{\"injected_evil\":true,", 1);
    assert!(LockFile::from_json_str(&injected).is_err());

    // Unknown field inside `BrTerm::Literal` MUST be rejected!
    let bad_br_lit = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
br = [{ value = 0.5, source = "manual", typo_field = 123 }]
generator = { xsec_pb = 1.0, source = "genxsec", matching = "none" }
"#;
    assert!(AnalysisManifest::from_toml_str(bad_br_lit).is_err());

    // (d) [R-M7] Sparse 7D `interp = "none"` grid with <= 0 coordinate on Log axis loads directly into DiscreteND!
    let pack_7d = r#"
schema = "xsec-pack/0"
id = "sparse-7d"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "Test:2026"

[[process]]
id = "susy_7d"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "Test:2026"
unit = "pb"
interp = "none"
axes = [
  { name = "m1", scale = "log" },
  { name = "m2", scale = "log" },
  { name = "m3", scale = "linear" },
  { name = "m4", scale = "linear" },
  { name = "m5", scale = "linear" },
  { name = "m6", scale = "linear" },
  { name = "m7", scale = "linear" },
]
columns = ["m1", "m2", "m3", "m4", "m5", "m6", "m7", "xsec"]
points = [
  [1000.0, 0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 0.1234],
]
"#;
    let parsed_7d = Pack::from_toml_str(pack_7d, |_| None).unwrap();
    assert!(matches!(
        parsed_7d.processes[0].grid,
        ProcessGrid::DiscreteND(_)
    ));

    // (e) [R-m2] Individual factor validation, empty edition/license, negative expect_rel_tol!
    let two_neg_factors = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TwoNeg"
filter_eff = -0.5
k_factor = -2.0
generator = { xsec_pb = 10.0, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    assert!(matches!(
        build_lock(&two_neg_factors, &reg, LockOptions::default()),
        Err(XsecError::InvalidValue {
            field: "filter_eff",
            ..
        })
    ));

    let empty_ed = r#"
schema = "xsec-pack/0"
id = "empty-ed"
edition = ""
license = "CC0-1.0"
"#;
    assert!(Pack::from_toml_str(empty_ed, |_| None).is_err());

    let empty_lic = r#"
schema = "xsec-pack/0"
id = "empty-lic"
edition = "2026.01"
license = "   "
"#;
    assert!(Pack::from_toml_str(empty_lic, |_| None).is_err());

    let neg_tol = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
generator = { xsec_pb = 1.0, source = "genxsec", matching = "none" }
[[override]]
sample = "S1"
set = { xsec_pb = 2.0 }
expect = { xsec_pb = 1.0 }
expect_rel_tol = -0.01
reason = "bad tol"
source = "test"
"#;
    assert!(matches!(
        AnalysisManifest::from_toml_str(neg_tol),
        Err(XsecError::InvalidValue {
            field: "expect_rel_tol",
            ..
        })
    ));

    // (f) [R-m4] Glob brace expansion cap rejects pathological exponential patterns cleanly.
    let pathological = "{a,b}".repeat(15); // 2^15 = 32768 > 4096
    assert!(GlobPattern::parse(&pathological).is_err());

    // (g) [R-m1] UnknownBranchingRatio and UnknownProcess error messages omit sqrt_s=0 GeV and show TeV.
    let br_err = reg.resolve_br("pdg-br:nonexistent").unwrap_err();
    assert!(matches!(br_err, XsecError::UnknownBranchingRatio { .. }));
    assert!(!br_err.to_string().contains("sqrt_s=0"));
    let proc_err = reg
        .resolve_process("lhc-top:nonexistent", SqrtSGeV::from_tev(13.6).unwrap())
        .unwrap_err();
    assert!(proc_err.to_string().contains("13.6 TeV"));
}

// ============================================================================
// Bug 15 [Audit Fixes 24, 17, 11]: Typed units serde/overflow, non-physical lnN, sub-MeV AxisKey
// ============================================================================

#[test]
fn bug_15_units_serde_overflow_nuisance_bounds_and_sub_mev_axis_lookup() {
    use hep_xsec::{
        AxisScale, AxisSpec, DiscreteGrid, Grid1D, GridDatum, InterpMethod, Luminosity,
        RectilinearGrid, XsecUnit,
    };

    // (a) Fix 24: serde deserialization rejects negative/zero CrossSection & Luminosity unless signed.
    assert!(serde_json::from_str::<CrossSection>(r#"{"pb": -5.0}"#).is_err());
    assert!(serde_json::from_str::<CrossSection>(r#"{"pb": 0.0}"#).is_err());
    let signed_ok: CrossSection =
        serde_json::from_str(r#"{"pb": -5.0, "sign_policy": "signed_interference"}"#).unwrap();
    assert!(signed_ok.is_signed() && (signed_ok.pb() + 5.0).abs() < 1e-12);
    assert!(serde_json::from_str::<Luminosity>(r#"{"inv_pb": -1.0}"#).is_err());
    assert!(serde_json::from_str::<Luminosity>(r#"{"inv_pb": 0.0}"#).is_err());

    // Post-conversion overflow safety (never silently returns inf!).
    assert!(matches!(
        CrossSection::from_mb(1e300),
        Err(XsecError::InvalidValue { .. })
    ));
    assert!(matches!(
        CrossSection::from_unit_signed(1e300, XsecUnit::Mb),
        Err(XsecError::InvalidValue { .. })
    ));
    assert!(matches!(
        CrossSection::from_pb(1e300).unwrap().checked_scale(1e10),
        Err(XsecError::InvalidValue { .. })
    ));
    assert!(matches!(
        CrossSection::from_pb(1e308)
            .unwrap()
            .checked_add(CrossSection::from_pb(1e308).unwrap()),
        Err(XsecError::InvalidValue { .. })
    ));
    assert!(matches!(
        Luminosity::from_inv_fb(1e306),
        Err(XsecError::InvalidValue { .. })
    ));

    // (b) Fix 17: down >= 1.0 rejected cleanly by to_combine_lnn() and to_pyhf_normsys().
    let bad_rel = AsymRel::new(1.0, 0.2).unwrap();
    assert!(matches!(
        bad_rel.to_combine_lnn(),
        Err(XsecError::InvalidUncertainty(_))
    ));
    assert!(matches!(
        bad_rel.to_pyhf_normsys(),
        Err(XsecError::InvalidUncertainty(_))
    ));
    let worse_rel = AsymRel::new(1.5, 0.2).unwrap();
    assert!(worse_rel.to_combine_lnn().is_err());
    let bad_unc = TheoryUnc::new(TotalRule::Given, Some(bad_rel), BTreeMap::new()).unwrap();
    assert!(bad_unc.to_combine_lnn().is_err());
    assert!(bad_unc.to_pyhf_normsys().is_err());
    let ok_rel = AsymRel::new(0.99, 0.5).unwrap();
    let (kdn, kup) = ok_rel.to_combine_lnn().unwrap();
    assert!((kdn - 0.01).abs() < 1e-12 && (kup - 1.5).abs() < 1e-12);

    // (c) Fix 11: sub-MeV log-scale coupling axis hits EVERY exact node bit-for-bit under all grid types!
    let couplings = vec![1e-4, 2e-4, 4e-4, 8e-4, 1.2e-3];
    let sigmas = [1e-6, 4e-6, 1.6e-5, 6.4e-5, 1.44e-4];
    let data: Vec<GridDatum> = sigmas
        .iter()
        .map(|&s| GridDatum {
            xsec: CrossSection::from_pb(s).unwrap(),
            unc: TheoryUnc::zero(),
        })
        .collect();
    let axis = AxisSpec {
        name: "g_dm".to_string(),
        unit: None,
        scale: AxisScale::Log,
    };
    for mode in [
        InterpMethod::Pchip,
        InterpMethod::Linear,
        InterpMethod::None,
    ] {
        let g = Grid1D::new(axis.clone(), mode, couplings.clone(), data.clone()).unwrap();
        for (&c, &s) in couplings.iter().zip(sigmas.iter()) {
            let res = g.eval("dm_coupling", c).unwrap();
            assert!(res.exact_node);
            assert_eq!(res.xsec.pb().to_bits(), s.to_bits());
            assert!(res.provenance.recompute_value().is_ok());
        }
    }
    // Off-node Linear returns interp_err_pb: None (NOT Some(0.0)); < 4-node PCHIP fallback also returns None!
    let g_lin = Grid1D::new(
        axis.clone(),
        InterpMethod::Linear,
        couplings.clone(),
        data.clone(),
    )
    .unwrap();
    let res_lin = g_lin.eval("dm_coupling", 3e-4).unwrap();
    assert!(!res_lin.exact_node);
    assert_eq!(res_lin.interp_err_pb, None);
    let g_short = Grid1D::new(
        axis.clone(),
        InterpMethod::Pchip,
        couplings[..2].to_vec(),
        data[..2].to_vec(),
    )
    .unwrap();
    let res_short = g_short.eval("dm_coupling", 1.5e-4).unwrap();
    assert!(!res_short.exact_node);
    assert_eq!(res_short.interp_err_pb, None);

    // 2D DiscreteGrid and RectilinearGrid on sub-MeV couplings have zero false duplicate errors!
    let axes2d = vec![
        axis.clone(),
        AxisSpec {
            name: "g_q".to_string(),
            unit: None,
            scale: AxisScale::Log,
        },
    ];
    let pts2d = vec![
        (vec![1e-4, 2e-4], data[0].clone()),
        (vec![1e-4, 1.2e-3], data[1].clone()),
        (vec![1.2e-3, 2e-4], data[2].clone()),
        (vec![1.2e-3, 1.2e-3], data[3].clone()),
    ];
    let disc = DiscreteGrid::from_points("dm_2d_disc", axes2d.clone(), &pts2d).unwrap();
    let rect = RectilinearGrid::try_from_points("dm_2d_rect", axes2d, InterpMethod::Linear, &pts2d)
        .unwrap();
    for (coords, datum) in &pts2d {
        let p = BTreeMap::from([("g_dm".into(), coords[0]), ("g_q".into(), coords[1])]);
        let rd = disc.eval("dm_2d_disc", &p).unwrap();
        let rr = rect.eval("dm_2d_rect", &p).unwrap();
        assert_eq!(rd.xsec.pb().to_bits(), datum.xsec.pb().to_bits());
        assert_eq!(rr.xsec.pb().to_bits(), datum.xsec.pb().to_bits());
    }

    // Mismatched total_rule across adjacent grid nodes fails loudly during interpolation.
    let mismatch_data = vec![
        GridDatum {
            xsec: CrossSection::from_pb(10.0).unwrap(),
            unc: TheoryUnc::new(
                TotalRule::Quadrature,
                None,
                BTreeMap::from([("scale".into(), UncComponent::new(0.05, 0.05, None).unwrap())]),
            )
            .unwrap(),
        },
        GridDatum {
            xsec: CrossSection::from_pb(5.0).unwrap(),
            unc: TheoryUnc::new(
                TotalRule::Linear,
                None,
                BTreeMap::from([("scale".into(), UncComponent::new(0.05, 0.05, None).unwrap())]),
            )
            .unwrap(),
        },
    ];
    let g_mis = Grid1D::new(
        axis,
        InterpMethod::Linear,
        vec![100.0, 200.0],
        mismatch_data,
    )
    .unwrap();
    assert!(matches!(
        g_mis.eval("mismatch", 150.0),
        Err(XsecError::InvalidUncertainty(_))
    ));

    // SqrtSGeV accepts LEP (91 GeV), FCC-ee (240 GeV), LHC injection (0.9 TeV), rejects GeV mistakes.
    assert_eq!(SqrtSGeV::from_tev(0.0912).unwrap().gev(), 91);
    assert_eq!(SqrtSGeV::from_tev(0.24).unwrap().gev(), 240);
    assert_eq!(SqrtSGeV::from_tev(0.9).unwrap().gev(), 900);
    assert!(SqrtSGeV::from_tev(0.04).is_err());
    assert!(SqrtSGeV::from_tev(13600.0).is_err());
}

// ============================================================================
// Bug 16 [Audit Fixes 2, 3, 4, 10, 12, 14, 22, 23 & §7]: Pinning, Scoping, Provenance, Schema, Lints
// ============================================================================

#[test]
fn bug_16_provenance_pinning_scoping_schema_peeking_exporters_and_lints() {
    use hep_xsec::export::{export_csv, LatexUnits};
    use hep_xsec::PackRegistry;

    // (a) Schema peeking: future `/1` schemas report unsupported schema even with unknown fields!
    let future_pack = r#"
schema = "xsec-pack/1"
id = "future"
edition = "2030"
license = "CC-BY-4.0"
brand_new_v1_field = 42
"#;
    let err_p = Pack::from_toml_str(future_pack, |_| None).unwrap_err();
    assert!(err_p
        .to_string()
        .contains("unsupported schema 'xsec-pack/1'"));

    let future_manifest = r#"
schema = "xsec-analysis/1"
brand_new_v1_field = true
"#;
    let err_m = AnalysisManifest::from_toml_str(future_manifest).unwrap_err();
    assert!(err_m
        .to_string()
        .contains("unsupported analysis schema 'xsec-analysis/1'"));

    let future_lock =
        r#"{"schema":"xsec-lock/1","brand_new_v1_field":123,"lock_sha256":"0","payload":{}}"#;
    let err_l = LockFile::from_json_str(future_lock).unwrap_err();
    assert!(err_l
        .to_string()
        .contains("unsupported lock schema 'xsec-lock/1'"));

    // (b) Reject unknown grid columns in pack.rs (never silently treat typos as symmetric unc!).
    let typo_col_pack = r#"
schema = "xsec-pack/0"
id = "typo-col"
edition = "2026"
license = "CC0-1.0"
[[source]]
key = "Test:2026"
[[process]]
id = "sig"
sqrt_s_tev = 13.6
cc = "self"
order = { label = "LO" }
source = "Test:2026"
unit = "pb"
axes = [{ name = "m_x", scale = "log" }]
columns = ["m_x", "xsec", "scael_typo"]
points = [[100.0, 10.0, 0.05], [200.0, 2.0, 0.05]]
[process.unc]
kind = "rel"
total_rule = "quadrature"
"#;
    assert!(matches!(
        Pack::from_toml_str(typo_col_pack, |_| None),
        Err(XsecError::InvalidPack { .. })
    ));

    // (c) Fix 23: empty override reason/source, unknown [lint] key, force_deny on XS005 & XS009!
    let empty_reason = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
generator = { xsec_pb = 1.0, source = "gen", matching = "none" }
[[override]]
sample = "S1"
set = { xsec_pb = 2.0 }
reason = "   "
source = "AN"
"#;
    assert!(AnalysisManifest::from_toml_str(empty_reason).is_err());

    let bad_lint_key = r#"
schema = "xsec-analysis/0"
[lint]
XS999 = "allow"
"#;
    assert!(AnalysisManifest::from_toml_str(bad_lint_key).is_err());

    let reg = hep_xsec::bundled_registry().unwrap();
    // Attempt to downgrade force_deny XS009 (matched LHE) and XS005 (EnergyMismatch) via [lint] & allow_lints -> MUST stay Deny!
    let force_deny_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[lint]
XS009 = "allow"
XS005 = "allow"
[[sample]]
name = "MatchedLhe"
generator = { xsec_pb = 100.0, source = "lhe", matching = "mlm", lhe_level = true }
allow_lints = [{ rule = "XS009", reason = "trying to bypass" }]
[[sample]]
name = "WrongEnergy"
sqrt_s_tev = 7.0
process = "lhc-top:ttbar"
generator = { xsec_pb = 100.0, source = "gen", matching = "none" }
allow_lints = [{ rule = "XS005", reason = "trying to drop sample" }]
"#,
    )
    .unwrap();
    let fd_res = build_lock(&force_deny_manifest, &reg, LockOptions::default()).unwrap();
    assert!(fd_res.lint_report.has_rule(LintRule::RawLheNormalization));
    assert!(fd_res.lint_report.has_rule(LintRule::EnergyMismatch));
    assert_eq!(fd_res.lint_report.denied_count(), 2);

    // (d) Fix 10: unknown sample/route params fail with UnexpectedParameter even with [defaults.params]!
    let typo_param = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.09 }
[[sample]]
name = "HiggsTypo"
process = "lhc-higgs-wg:ggf"
params = { mH = 125.09 }
generator = { xsec_pb = 52.17, source = "gen", matching = "none" }
"#,
    )
    .unwrap();
    assert!(matches!(
        build_lock(&typo_param, &reg, LockOptions::default()),
        Err(XsecError::UnexpectedParameter { ref param, .. }) if param == "mH"
    ));

    // (e) Provenance, EntryOrigin, Derived expansion, Subprocess XS014 overlap, XS017 BR-only guard,
    //     edition scoping (Fix 3), digest pinning (Fix 2), ExplainReport (with/without registry),
    //     and non-hashed LockFile.meta + semantic validation on read (Fix 12)!
    let pack_v1_toml = r#"
schema = "xsec-pack/0"
id = "demo-higgs"
edition = "ed1"
license = "CC-BY-4.0"
superseded_by = "demo-higgs@ed2"

[[source]]
key = "Demo:2024"
doi = "10.1000/demo1"
kind = "paper"
revision = "v1"
accessed = "2026-01-01"
license = "CC-BY-4.0"

[[source]]
key = "Method:2024"
arxiv = "2401.00001"
kind = "report"

[[process]]
id = "zh"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
includes = ["subprocess:demo-higgs:ggzh"]
source = "Demo:2024"
method_refs = ["Method:2024"]
symbol = "\\sigma_{ZH}"
unit = "fb"
value = 943.9
origin = { kind = "transcribed", locator = "Table 1", printed = "943.9", printed_unit = "fb" }

[[process]]
id = "ggzh"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "Demo:2024"
unit = "pb"
value = 0.1360
origin = { kind = "transcribed", locator = "Table 2", printed = "0.1360", printed_unit = "pb" }

[[br]]
id = "w_1f"
source = "Demo:2024"
value = 0.1086
origin = { kind = "transcribed", locator = "PDG Table", printed = "0.1086" }

[[br]]
id = "w_3f"
source = "Demo:2024"
value = 0.3258
origin = { kind = "derived", op = "scale", factor = 3.0, inputs = ["demo-higgs:w_1f"], note = "3 lepton flavors" }
"#;
    let pack_v2_toml = r#"
schema = "xsec-pack/0"
id = "demo-higgs"
edition = "ed2"
license = "CC-BY-4.0"

[[source]]
key = "Demo:2026"
doi = "10.1000/demo2"
kind = "paper"

[[process]]
id = "zh"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "Demo:2026"
unit = "pb"
value = 0.9500
origin = { kind = "transcribed", locator = "Table 1", printed = "0.9500", printed_unit = "pb" }
"#;
    let p1 = Pack::from_toml_str(pack_v1_toml, |_| None).unwrap();
    let p2 = Pack::from_toml_str(pack_v2_toml, |_| None).unwrap();
    assert_eq!(p1.content_sha256.len(), 64);
    assert_ne!(p1.content_sha256, p2.content_sha256);

    let mut custom_reg = PackRegistry::new();
    custom_reg.mount(p1.clone()).unwrap();
    custom_reg.mount(p2.clone()).unwrap();

    // Because `ed1` declares `superseded_by = "demo-higgs@ed2"`, unpinned lookup auto-resolves
    // cleanly to `ed2`, while mounting a third non-superseded edition triggers `AmbiguousMatch`
    // formatting candidates cleanly as `pack@ed:slug` (NOT `pack@ed:pack:slug`)!
    let (auto_pack, _, auto_from) = custom_reg
        .resolve_process_detailed("demo-higgs:zh", SqrtSGeV::from_tev(13.6).unwrap(), None)
        .unwrap();
    assert_eq!(auto_pack.edition, "ed2");
    assert_eq!(auto_from, vec!["demo-higgs@ed1:zh"]);

    let p3 = Pack::from_toml_str(&pack_v2_toml.replace("ed2", "ed3"), |_| None).unwrap();
    let mut amb_reg = custom_reg.clone();
    amb_reg.mount(p3).unwrap();
    let amb = amb_reg
        .resolve_process("demo-higgs:zh", SqrtSGeV::from_tev(13.6).unwrap())
        .unwrap_err();
    match amb {
        XsecError::AmbiguousMatch { candidates, .. } => {
            assert_eq!(candidates, vec!["demo-higgs@ed2:zh", "demo-higgs@ed3:zh"]);
        }
        other => panic!("expected AmbiguousMatch, got {other:?}"),
    }

    // Explicit `pack@edition:slug` lookup works cleanly!
    let out_ed1 = custom_reg
        .lookup(
            "demo-higgs@ed1:zh",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &BTreeMap::new(),
        )
        .unwrap();
    assert!((out_ed1.eval.xsec.pb() - 0.9439).abs() < 1e-12);
    assert!(out_ed1.eval.provenance.recompute_value().is_ok());

    // Derived BR expansion works and verifies via recompute_value!
    let br_report = custom_reg
        .explain_br("demo-higgs@ed1:w_3f", &BTreeMap::new())
        .unwrap();
    assert!(br_report.check_exact);
    let br_txt = br_report.render_text();
    assert!(br_txt.contains("LaTeX:"));
    assert!(br_txt.contains("check: recomputed"));
    let br_json = br_report.render_json().unwrap();
    assert!(br_json.contains("\"schema\": \"xsec-explain/unstable\""));
    let br_tex = br_report.render_latex();
    assert!(br_tex.contains("\\begin{align*}") && br_tex.contains("\\begin{tabular}"));

    // Fix 14 + Fix 3: `manifest.packs = ["demo-higgs@ed2"]` scopes production `zh` to `ed2`,
    // while explicitly using `demo-higgs@ed1:w_3f` ONLY as BR MUST NOT trigger XS017!
    let br_only_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
x-owner = "audit-test"
packs = ["demo-higgs@ed2"]
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ZH_ed2_with_ed1_br"
process = "demo-higgs:zh"
br = ["demo-higgs@ed1:w_3f", "demo-higgs@ed1:w_3f"]
generator = { xsec_pb = 0.100, source = "gen", matching = "none" }
"#,
    )
    .unwrap();
    assert!(br_only_manifest.extensions.contains_key("x-owner"));
    let res_br_only = build_lock(&br_only_manifest, &custom_reg, LockOptions::default()).unwrap();
    assert!(
        !res_br_only.lint_report.has_rule(LintRule::StalePackEdition),
        "BR-only use of superseded ed1 must NOT emit XS017"
    );
    assert!(
        !res_br_only
            .lint_report
            .has_rule(LintRule::ProvenanceLocatorMissing),
        "all bound entries have origin -> XS019 must NOT fire"
    );

    // Subprocess overlap (`zh` includes `subprocess:demo-higgs:ggzh` + `ggzh` in same campaign) triggers XS014!
    let overlap_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
packs = ["demo-higgs@ed1"]
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ZH_incl"
campaign = "Summer22EE"
process = "demo-higgs:zh"
generator = { xsec_pb = 0.94, source = "gen", matching = "none" }
[[sample]]
name = "ggZH_sub"
campaign = "Summer22EE"
process = "demo-higgs:ggzh"
generator = { xsec_pb = 0.136, source = "gen", matching = "none" }
"#,
    )
    .unwrap();
    let res_ov = build_lock(&overlap_manifest, &custom_reg, LockOptions::default()).unwrap();
    assert!(res_ov
        .lint_report
        .has_rule(LintRule::DatasetOverlapDoubleCount));

    // LockFile.meta outside payload does NOT alter lock_sha256!
    let mut lock_with_meta = res_br_only.lock.clone();
    lock_with_meta
        .meta
        .insert("note".to_string(), serde_json::json!("non-hashed"));
    let meta_json = lock_with_meta.to_canonical_json().unwrap();
    let reparsed = LockFile::from_json_str(&meta_json).unwrap();
    assert_eq!(reparsed.lock_sha256, res_br_only.lock.lock_sha256);
    assert_eq!(
        reparsed.meta.get("note"),
        Some(&serde_json::json!("non-hashed"))
    );

    // LockedSample::explain works both WITH and WITHOUT registry, and fails on digest mismatch (Fix 2)!
    let s_lock = &res_br_only.lock.payload.samples["ZH_ed2_with_ed1_br"];
    let exp_offline = s_lock.explain(&res_br_only.lock, None).unwrap();
    assert!(exp_offline.check_exact);
    let exp_online = s_lock
        .explain(&res_br_only.lock, Some(&custom_reg))
        .unwrap();
    assert!(exp_online.check_exact);

    // Fix 2: tampered pack digest in registry fails export_json_resolved and explain loudly!
    let mut tampered_reg = PackRegistry::new();
    tampered_reg.mount(p1).unwrap();
    let p2_tampered =
        Pack::from_toml_str(&pack_v2_toml.replace("0.9500", "0.9501"), |_| None).unwrap();
    tampered_reg.mount(p2_tampered).unwrap();
    assert!(matches!(
        export_json_resolved(&res_br_only.lock, &tampered_reg),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        s_lock.explain(&res_br_only.lock, Some(&tampered_reg)),
        Err(XsecError::InvalidLock(_))
    ));

    // Fix 12: forged-but-rehashed lockfile with negative xsec_pb and signed=false is rejected on read!
    let mut forged_payload = res_br_only.lock.payload.clone();
    forged_payload
        .samples
        .get_mut("ZH_ed2_with_ed1_br")
        .unwrap()
        .xsec_pb = Some(-1.0);
    let forged_lock = LockFile::from_payload(forged_payload).unwrap();
    let forged_json = forged_lock.to_canonical_json().unwrap();
    assert!(matches!(
        LockFile::from_json_str(&forged_json),
        Err(XsecError::InvalidLock(_))
    ));

    // Off-node sample explains WITHOUT registry using deferred_brackets AND WITH registry using PCHIP!
    let off_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_off"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.045 }
br = ["lhc-higgs-wg:br_h_to_gamgam"]
generator = { xsec_pb = 0.118, source = "gen", matching = "none" }
"#,
    )
    .unwrap();
    let off_res = build_lock(&off_manifest, &reg, LockOptions::default()).unwrap();
    assert!(
        !off_res
            .lint_report
            .has_rule(LintRule::ProvenanceLocatorMissing),
        "bundled lhc-higgs-wg entries now populate origin locators, so XS019 must not fire"
    );
    let off_s = &off_res.lock.payload.samples["ggF_off"];
    assert!(off_s.deferred_brackets.is_some());
    let off_exp_no_reg = off_s.explain(&off_res.lock, None).unwrap();
    assert!(off_exp_no_reg.render_text().contains("2611.26281"));
    let off_exp_with_reg = off_s.explain(&off_res.lock, Some(&reg)).unwrap();
    assert!(off_exp_with_reg.value > 0.11 && off_exp_with_reg.value < 0.13);

    // Custom pack WITHOUT [origin] triggers XS019 and explicitly reports missing locator!
    let no_origin_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "no-origin-demo"
edition = "2026.01"
license = "LicenseRef-Unspecified"
[[source]]
key = "Custom:2026"
[[process]]
id = "sig"
sqrt_s_tev = 13.6
cc = "self"
order = { label = "LO" }
source = "Custom:2026"
unit = "pb"
value = 5.0
"#,
        |_| None,
    )
    .unwrap();
    let mut no_orig_reg = PackRegistry::new();
    no_orig_reg.mount(no_origin_pack).unwrap();
    let no_orig_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NoOrig"
process = "no-origin-demo:sig"
generator = { xsec_pb = 5.0, source = "gen", matching = "none" }
"#,
    )
    .unwrap();
    let no_orig_res = build_lock(&no_orig_manifest, &no_orig_reg, LockOptions::default()).unwrap();
    assert!(no_orig_res
        .lint_report
        .has_rule(LintRule::ProvenanceLocatorMissing));
    let no_orig_exp = no_orig_res.lock.payload.samples["NoOrig"]
        .explain(&no_orig_res.lock, None)
        .unwrap();
    assert!(no_orig_exp
        .render_text()
        .contains("locator: not recorded in pack 'no-origin-demo'"));

    // Fix 4 & Fix 22: CSV whole floats + overridden flag + factors=None + LaTeX Auto Generator unit alignment!
    let ov_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "SmallAuto"
process = "lhc-higgs-wg:wph"
params = { m_h = 125.0 }
generator = { xsec_pb = 1.2, source = "gen", matching = "none" }
[[sample]]
name = "OverriddenOne"
process = "lhc-top:ttbar"
generator = { xsec_pb = 800.0, source = "gen", matching = "none" }
[[override]]
sample = "OverriddenOne"
set = { xsec_pb = 125.0 }
reason = "Fixed benchmark"
source = "ARC"
"#,
    )
    .unwrap();
    let ov_lock = build_lock(&ov_manifest, &reg, LockOptions::default())
        .unwrap()
        .lock;
    let exp_payload: ExportPayload = serde_json::from_str(&export_json(&ov_lock).unwrap()).unwrap();
    let ov_row = exp_payload
        .samples
        .iter()
        .find(|r| r.name == "OverriddenOne")
        .unwrap();
    assert!(ov_row.overridden);
    assert_eq!(ov_row.override_reason.as_deref(), Some("Fixed benchmark"));
    assert!(
        ov_row.factors.is_none(),
        "overridden ExportRow must omit factors so factors never disagree with xsec_pb"
    );
    let csv = export_csv(&ov_lock).unwrap();
    let ov_csv_line = csv
        .lines()
        .find(|l| l.starts_with("OverriddenOne,"))
        .unwrap();
    assert!(ov_csv_line.contains(",13.0,125.0,"));
    assert!(ov_csv_line.contains(",true,"));

    // LaTeX Auto unit alignment: SmallAuto has xsec=0.840 pb (<1 -> fb), generator=1.2 pb -> MUST be 1200 fb (NOT 1.2 pb!)
    let tex_auto =
        export_table(&ov_lock, &LatexOptions::new().with_units(LatexUnits::Auto)).unwrap();
    let small_line = tex_auto.lines().find(|l| l.contains("SmallAuto")).unwrap();
    assert!(
        small_line.contains("$1200$\\,fb"),
        "Generator sigma must use same unit (fb) as row sigma under LatexUnits::Auto: {small_line}"
    );
}

// ============================================================================
// External Audit Named Regression Tests (Fixes 2–24)
// ============================================================================

const MY_SIG_V1_TOML: &str = r#"
schema  = "xsec-pack/0"
id      = "my-sig"
edition = "v1"
license = "CC0-1.0"

[[source]]
key = "MySig:2026"

[[process]]
id         = "scalar_boson"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nlo", label = "NLO" }
source     = "MySig:2026"
origin     = { kind = "transcribed", locator = "Table 1", printed = "tabulated" }
unit       = "pb"
axes       = [{ name = "m_x", unit = "GeV", scale = "log" }]
interp     = "pchip"
table      = "grid.csv"
"#;

const MY_SIG_V1_CSV: &str = "\
m_x,xsec
100.0,10.0
200.0,2.5
300.0,0.8
400.0,0.3
";

#[test]
fn export_offnode_errors_when_locked_edition_not_mounted() {
    use hep_xsec::PackRegistry;

    let p_v1 = Pack::from_toml_str(MY_SIG_V1_TOML, |n| {
        (n == "grid.csv").then_some(MY_SIG_V1_CSV)
    })
    .unwrap();
    let mut reg_v1 = PackRegistry::new();
    reg_v1.mount(p_v1).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_150_offnode"
process = "my-sig:scalar_boson"
params = { m_x = 150.0 }
generator = { xsec_pb = 5.0, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg_v1, LockOptions::new())
        .unwrap()
        .lock;
    assert!(!lock.payload.samples["Sig_150_offnode"].exact_node);

    // Mount ONLY my-sig@v2 (edition v1 is absent) -> every resolved export MUST error!
    let p_v2_toml = MY_SIG_V1_TOML.replace("edition = \"v1\"", "edition = \"v2\"");
    let p_v2 =
        Pack::from_toml_str(&p_v2_toml, |n| (n == "grid.csv").then_some(MY_SIG_V1_CSV)).unwrap();
    let mut reg_v2 = PackRegistry::new();
    reg_v2.mount(p_v2).unwrap();

    assert!(matches!(
        export_json_resolved(&lock, &reg_v2),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        export_csv_resolved(&lock, &reg_v2),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        export_table_resolved(&lock, Some(&reg_v2), &LatexOptions::new()),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        lock.payload.samples["Sig_150_offnode"].explain(&lock, Some(&reg_v2)),
        Err(XsecError::InvalidLock(_))
    ));
}

#[test]
fn export_errors_on_pack_digest_mismatch() {
    use hep_xsec::PackRegistry;

    let p_v1 = Pack::from_toml_str(MY_SIG_V1_TOML, |n| {
        (n == "grid.csv").then_some(MY_SIG_V1_CSV)
    })
    .unwrap();
    let mut reg_orig = PackRegistry::new();
    reg_orig.mount(p_v1).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_150_offnode"
process = "my-sig:scalar_boson"
params = { m_x = 150.0 }
generator = { xsec_pb = 5.0, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg_orig, LockOptions::new())
        .unwrap()
        .lock;

    // Quietly edit a table value under the SAME id & edition (`my-sig@v1`) -> SHA-256 mismatch!
    let edited_csv = MY_SIG_V1_CSV.replace("200.0,2.5", "200.0,2.6");
    let p_v1_edited = Pack::from_toml_str(MY_SIG_V1_TOML, |n| {
        (n == "grid.csv").then_some(edited_csv.as_str())
    })
    .unwrap();
    let mut reg_edited = PackRegistry::new();
    reg_edited.mount(p_v1_edited).unwrap();

    let err_json = export_json_resolved(&lock, &reg_edited).unwrap_err();
    assert!(
        matches!(err_json, XsecError::InvalidLock(ref msg) if msg.contains("digest") || msg.contains("sha256") || msg.contains("SHA-256")),
        "expected digest mismatch InvalidLock, got {err_json:?}"
    );
    assert!(matches!(
        export_csv_resolved(&lock, &reg_edited),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        export_table_resolved(&lock, Some(&reg_edited), &LatexOptions::new()),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        lock.payload.samples["Sig_150_offnode"].explain(&lock, Some(&reg_edited)),
        Err(XsecError::InvalidLock(_))
    ));
}

#[test]
fn manifest_pack_pin_disambiguates_two_mounted_editions() {
    let mut reg = hep_xsec::bundled_registry().unwrap();
    // Mount a second non-superseded edition (`r6-2028`) alongside bundled `lhc-higgs-wg@r5-2026` at 13.0 TeV.
    let yr4_bp = hep_xsec_data::ALL_PACKS
        .iter()
        .find(|p| p.id == "lhc-higgs-wg" && p.edition == "yr4")
        .unwrap();
    let r6_content = yr4_bp
        .content
        .replace("edition = \"yr4\"", "edition = \"r6-2028\"");
    let r6_pack = Pack::from_toml_str(&r6_content, |name| {
        yr4_bp
            .tables
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
    })
    .unwrap();
    reg.mount(r6_pack).unwrap();

    // Unpinned lookup at 13.0 TeV is strictly ambiguous between the two non-superseded editions `r5-2026` and `r6-2028`.
    assert!(matches!(
        reg.resolve_process("lhc-higgs-wg:ggf", SqrtSGeV::from_tev(13.0).unwrap()),
        Err(XsecError::AmbiguousMatch { .. })
    ));

    // (1) Manifest-level pin `packs = ["lhc-higgs-wg@yr4"]` resolves bare `lhc-higgs-wg:ggf` cleanly!
    let manifest_pin = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
packs = ["lhc-higgs-wg@yr4"]
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "ggF_13TeV"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 48.52, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let res_pin = build_lock(&manifest_pin, &reg, LockOptions::new()).unwrap();
    assert_eq!(res_pin.lint_report.denied_count(), 0);
    assert_eq!(
        res_pin.lock.payload.samples["ggF_13TeV"].process.as_deref(),
        Some("lhc-higgs-wg:ggf@yr4")
    );

    // (2) Process-level pin `process = "lhc-higgs-wg@yr4:ggf"` resolves cleanly without manifest packs!
    let proc_pin = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "ggF_yr4_explicit"
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 48.52, source = "genxsec", matching = "none" }
[[sample]]
name = "ggF_r5_explicit"
process = "lhc-higgs-wg@r5-2026:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 47.98, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let res_proc = build_lock(&proc_pin, &reg, LockOptions::new()).unwrap();
    assert_eq!(res_proc.lint_report.denied_count(), 0);
    assert_eq!(
        res_proc.lock.payload.samples["ggF_yr4_explicit"]
            .process
            .as_deref(),
        Some("lhc-higgs-wg:ggf@yr4")
    );
    assert_eq!(
        res_proc.lock.payload.samples["ggF_r5_explicit"]
            .process
            .as_deref(),
        Some("lhc-higgs-wg:ggf@r5-2026")
    );
}

#[test]
fn csv_integral_floats_keep_decimal_point() {
    use hep_xsec::export::export_csv;
    use hep_xsec::PackRegistry;

    let unit_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "unit-float"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "Unit:2026"
[[process]]
id = "one_pb"
sqrt_s_tev = 13.0
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "Unit:2026"
origin = { kind = "transcribed", locator = "Table 1", printed = "1.0 pb" }
unit = "pb"
value = 1.0
"#,
        |_| None,
    )
    .unwrap();
    let mut reg = PackRegistry::new();
    reg.mount(unit_pack).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "UnityRow"
process = "unit-float:one_pb"
br = [{ value = 1.0, source = "unity" }]
filter_eff = 1.0
multiplicity = 1.0
k_ew = 1.0
generator = { xsec_pb = 1.0, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let csv = export_csv(&lock).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 2);
    let cells: Vec<&str> = lines[1].split(',').collect();
    // Header indices:
    // 2=sqrt_s_tev, 3=xsec_pb, 5=sigma_pb, 6=br, 7=filter_eff, 8=multiplicity, 9=k_factor, 10=k_ew, 15=implied_k
    assert_eq!(cells[2], "13.0");
    assert_eq!(cells[3], "1.0");
    assert_eq!(cells[5], "1.0");
    assert_eq!(cells[6], "1.0");
    assert_eq!(cells[7], "1.0");
    assert_eq!(cells[8], "1.0");
    assert_eq!(cells[9], "1.0");
    assert_eq!(cells[10], "1.0");
    assert_eq!(cells[15], "1.0");
}

#[test]
fn csv_row_with_extra_cells_is_denied_not_shifted() {
    let shifted_csv = "\
name,xsec_pb
GoodSample,12.5
BadSample,6,077.22
";
    let rep = check_table_str(shifted_csv, TableFormat::Csv).unwrap();
    assert!(rep.has_errors(), "row with extra cells must be denied");
    let bad_row = rep.rows.iter().find(|r| r.name == "BadSample").unwrap();
    assert!(
        bad_row.xsec_pb.is_none(),
        "extra cells must NOT be silently shifted/parsed as {:?}",
        bad_row.xsec_pb
    );
    let finding = rep
        .findings
        .iter()
        .find(|f| f.row.as_deref() == Some("BadSample"))
        .unwrap();
    assert_eq!(finding.severity, LintLevel::Deny);
    assert_eq!(finding.code, "TBL_COLUMN_COUNT_MISMATCH");
}

#[test]
fn imported_packs_never_assert_cc_by() {
    use hep_xsec::import::{
        import_susy_wg_json, parse_xsdb_json, GenXSecReport, PmgDatabase, SusyWgFormat,
        DEFAULT_IMPORT_LICENSE,
    };

    assert_eq!(DEFAULT_IMPORT_LICENSE, "LicenseRef-Unspecified");

    // 1. ATLAS PMG
    let pmg_raw = "dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag\n\
                   410470 PhPy8EG_ttbar 729.77 0.54382 1.139756 0.048 -0.056 PowhegPythia8EvtGen e6337\n";
    let pmg_toml = PmgDatabase::parse_str(pmg_raw)
        .unwrap()
        .to_pack_toml("imp-pmg", "mc23", 13.6, "ATLAS:PMG")
        .unwrap();
    let pmg_pack = Pack::from_toml_str(&pmg_toml, |_| None).unwrap();
    assert_eq!(pmg_pack.license, "LicenseRef-Unspecified");
    assert_ne!(pmg_pack.license, "CC-BY-4.0");

    // 2. CMS GenXSecAnalyzer
    let gx_raw = "After filter: final cross section = 1.234e+02 +- 5.0e-01 pb\n";
    let gx_toml = GenXSecReport::parse_str(gx_raw)
        .unwrap()
        .to_pack_toml(
            "imp-gx",
            "2026.01",
            "sig",
            13.6,
            hep_xsec::MatchingScheme::None,
        )
        .unwrap();
    let gx_pack = Pack::from_toml_str(&gx_toml, |_| None).unwrap();
    assert_eq!(gx_pack.license, "LicenseRef-Unspecified");
    assert_ne!(gx_pack.license, "CC-BY-4.0");

    // 3. CMS XSDB
    let xsdb_raw = r#"[{"process_name":"TT_test","cross_section":833.9}]"#;
    let xsdb_toml = parse_xsdb_json(xsdb_raw)
        .unwrap()
        .to_pack_toml("imp-xsdb", "2026.01", 13.6)
        .unwrap();
    let xsdb_pack = Pack::from_toml_str(&xsdb_toml, |_| None).unwrap();
    assert_eq!(xsdb_pack.license, "LicenseRef-Unspecified");
    assert_ne!(xsdb_pack.license, "CC-BY-4.0");

    // 4. SUSY-WG
    let susy_raw =
        r#"{"process_id":"gluino","parameters":["m_gl"],"data":{"1000":{"xsec_pb":0.325}}}"#;
    let susy_out =
        import_susy_wg_json(susy_raw, "imp-susy", "2026.01", 13.0, SusyWgFormat::Auto).unwrap();
    let susy_pack = Pack::from_toml_str(&susy_out.pack_toml, |name| {
        susy_out.tables.get(name).map(String::as_str)
    })
    .unwrap();
    assert_eq!(susy_pack.license, "LicenseRef-Unspecified");
    assert_ne!(susy_pack.license, "CC-BY-4.0");
}

#[test]
fn unknown_sample_param_key_is_denied() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.0 }

[[sample]]
name = "ggF_typo_mh"
process = "lhc-higgs-wg:ggf"
params = { mh = 125.38 }
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let err = build_lock(&manifest, &reg, LockOptions::new()).unwrap_err();
    assert!(
        matches!(err, XsecError::UnexpectedParameter { ref param, .. } if param == "mh"),
        "typo param key 'mh' must fail with UnexpectedParameter, NEVER silently lock 125.0 (got {err:?})"
    );
}

#[test]
fn sub_mev_spaced_axis_exact_nodes_roundtrip() {
    use hep_xsec::{AxisScale, AxisSpec, DiscreteGrid, Grid1D, GridDatum, InterpMethod};

    let couplings = vec![1e-4, 2e-4, 4e-4, 8e-4, 1.2e-3];
    let sigmas = [1e-6, 4e-6, 1.6e-5, 6.4e-5, 1.44e-4];
    let data: Vec<GridDatum> = sigmas
        .iter()
        .map(|&s| GridDatum {
            xsec: CrossSection::from_pb(s).unwrap(),
            unc: TheoryUnc::zero(),
        })
        .collect();
    let axis = AxisSpec {
        name: "g_dm".to_string(),
        unit: None,
        scale: AxisScale::Log,
    };

    for mode in [
        InterpMethod::Pchip,
        InterpMethod::Linear,
        InterpMethod::None,
    ] {
        let grid = Grid1D::new(axis.clone(), mode, couplings.clone(), data.clone()).unwrap();
        for (&c, &expected) in couplings.iter().zip(sigmas.iter()) {
            let res = grid.eval("sub_mev_1d", c).unwrap();
            assert!(res.exact_node);
            assert!(res.xsec.pb().is_finite());
            assert_eq!(res.xsec.pb().to_bits(), expected.to_bits());
        }
    }

    let axes2d = vec![
        axis,
        AxisSpec {
            name: "g_q".to_string(),
            unit: None,
            scale: AxisScale::Log,
        },
    ];
    let pts2d = vec![
        (vec![1e-4, 2e-4], data[0].clone()),
        (vec![1e-4, 1.2e-3], data[1].clone()),
        (vec![1.2e-3, 2e-4], data[2].clone()),
        (vec![1.2e-3, 1.2e-3], data[3].clone()),
    ];
    let disc = DiscreteGrid::from_points("sub_mev_2d", axes2d, &pts2d).unwrap();
    for (coords, datum) in &pts2d {
        let p = BTreeMap::from([("g_dm".into(), coords[0]), ("g_q".into(), coords[1])]);
        let res = disc.eval("sub_mev_2d", &p).unwrap();
        assert!(res.exact_node);
        assert_eq!(res.xsec.pb().to_bits(), datum.xsec.pb().to_bits());
    }
}

#[test]
fn future_schema_version_reports_unsupported_schema() {
    let err_pack = Pack::from_toml_str(
        "schema = \"xsec-pack/1\"\nid = \"f\"\nedition = \"1\"\nlicense = \"CC0-1.0\"\nfuture_v1_flag = true\n",
        |_| None,
    )
    .unwrap_err()
    .to_string();
    assert!(err_pack.contains("unsupported schema"), "{err_pack}");
    assert!(!err_pack.contains("unknown field"), "{err_pack}");

    let err_manifest =
        AnalysisManifest::from_toml_str("schema = \"xsec-analysis/1\"\nfuture_v1_flag = true\n")
            .unwrap_err()
            .to_string();
    assert!(
        err_manifest.contains("unsupported analysis schema"),
        "{err_manifest}"
    );
    assert!(!err_manifest.contains("unknown field"), "{err_manifest}");

    let err_lock = LockFile::from_json_str(
        r#"{"schema":"xsec-lock/1","future_v1_flag":true,"lock_sha256":"0","payload":{}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err_lock.contains("unsupported lock schema"), "{err_lock}");
    assert!(!err_lock.contains("unknown field"), "{err_lock}");

    // Semantic lock validation on read rejects validly-rehashed negative non-signed xsec_pb = -5.0!
    let reg = hep_xsec::bundled_registry().unwrap();
    let base_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_ok"
process = "lhc-top:ttbar"
generator = { xsec_pb = 923.6, source = "gen", matching = "none" }
"#,
    )
    .unwrap();
    let mut bad_payload = build_lock(&base_manifest, &reg, LockOptions::new())
        .unwrap()
        .lock
        .payload;
    bad_payload.samples.get_mut("TT_ok").unwrap().xsec_pb = Some(-5.0);
    let forged = LockFile::from_payload(bad_payload).unwrap();
    let forged_json = forged.to_canonical_json().unwrap();
    assert!(matches!(
        LockFile::from_json_str(&forged_json),
        Err(XsecError::InvalidLock(_))
    ));
}

#[test]
fn downstream_non_exhaustive_wildcard_compile_check() {
    use hep_xsec::import::ImportMeta;
    use hep_xsec::{Derivation, DerivedOp, EntryOrigin, SourceKind, XsecUnit};

    // Constructors work cleanly across crate boundary on #[non_exhaustive] option structs.
    let _lock_opts = LockOptions::new().with_strict(true);
    let _latex_opts = LatexOptions::new().with_siunitx(true).with_longtable(true);
    let _meta = ImportMeta::from_content("input.txt", "data").with_license("CC0-1.0");

    // Wildcard arms compile cleanly on every #[non_exhaustive] public enum.
    let err: XsecError = XsecError::SignedNormalizationRequired;
    let _ = match err {
        XsecError::SignedNormalizationRequired => "signed",
        _ => "other",
    };
    let rule = LintRule::DoubleCountedFactor;
    let _ = match rule {
        LintRule::DoubleCountedFactor => "XS003",
        _ => "other",
    };
    let unit = XsecUnit::Pb;
    let _ = match unit {
        XsecUnit::Pb => "pb",
        _ => "other",
    };
    let origin = EntryOrigin::Transcribed {
        locator: "Table 1".into(),
        printed: "1.0 pb".into(),
        printed_unit: Some("pb".into()),
    };
    let _ = match origin {
        EntryOrigin::Transcribed { .. } => "transcribed",
        _ => "other",
    };
    let deriv = Derivation::GeneratorAnchor {
        sample: "S".into(),
        source: "gen".into(),
        matching: hep_xsec::MatchingScheme::None,
        includes: vec![],
        unit: XsecUnit::Pb,
        value: 1.0,
    };
    let _ = match deriv {
        Derivation::GeneratorAnchor { .. } => "gen",
        _ => "other",
    };
    let kind = SourceKind::Paper;
    let _ = match kind {
        SourceKind::Paper => "paper",
        _ => "other",
    };
    let op = DerivedOp::Scale;
    let _ = match op {
        DerivedOp::Scale => "scale",
        _ => "other",
    };
}

#[test]
fn zh_and_ggzh_in_one_partition_raises_overlap_lint() {
    let reg = hep_xsec::bundled_registry().unwrap();

    for e_tev in [13.0, 13.6] {
        let overlap_toml = format!(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = {e_tev}
params = {{ m_h = 125.0 }}

[[sample]]
name = "ZH_inclusive"
partition = "HiggsVH"
process = "lhc-higgs-wg:zh"
generator = {{ xsec_pb = 0.90, source = "genxsec", matching = "none" }}

[[sample]]
name = "ggZH_subprocess"
partition = "HiggsVH"
process = "lhc-higgs-wg:ggzh"
generator = {{ xsec_pb = 0.13, source = "genxsec", matching = "none" }}
"#
        );
        let res = build_lock(
            &AnalysisManifest::from_toml_str(&overlap_toml).unwrap(),
            &reg,
            LockOptions::new(),
        )
        .unwrap();
        assert!(
            res.lint_report
                .has_rule(LintRule::DatasetOverlapDoubleCount),
            "zh + ggzh in one partition at {e_tev} TeV MUST trigger XS014 DATASET_OVERLAP_DOUBLE_COUNT"
        );
    }

    // Separate partitions must NOT false-fire XS014.
    let separate_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.0 }

[[sample]]
name = "ZH_inclusive"
partition = "ModelA"
process = "lhc-higgs-wg:zh"
generator = { xsec_pb = 0.94, source = "genxsec", matching = "none" }

[[sample]]
name = "ggZH_subprocess"
partition = "ModelB"
process = "lhc-higgs-wg:ggzh"
generator = { xsec_pb = 0.136, source = "genxsec", matching = "none" }
"#;
    let res_sep = build_lock(
        &AnalysisManifest::from_toml_str(separate_toml).unwrap(),
        &reg,
        LockOptions::new(),
    )
    .unwrap();
    assert!(!res_sep
        .lint_report
        .has_rule(LintRule::DatasetOverlapDoubleCount));
}

#[test]
fn lnn_rejects_down_ge_one() {
    for bad_down in [1.0, 1.2] {
        let asym = AsymRel::new(bad_down, 0.5).unwrap();
        assert!(matches!(
            asym.to_combine_lnn(),
            Err(XsecError::InvalidUncertainty(_))
        ));
        assert!(matches!(
            asym.to_pyhf_normsys(),
            Err(XsecError::InvalidUncertainty(_))
        ));

        let unc = TheoryUnc::new(TotalRule::Given, Some(asym), BTreeMap::new()).unwrap();
        assert!(matches!(
            unc.to_combine_lnn(),
            Err(XsecError::InvalidUncertainty(_))
        ));
        assert!(matches!(
            unc.to_pyhf_normsys(),
            Err(XsecError::InvalidUncertainty(_))
        ));
    }

    let ok = AsymRel::new(0.95, 0.5).unwrap();
    let (dn, up) = ok.to_combine_lnn().unwrap();
    assert!((dn - 0.05).abs() < 1e-12 && (up - 1.5).abs() < 1e-12);
}

#[cfg(feature = "cli")]
#[test]
fn import_requires_explicit_sqrt_s_when_source_has_none() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_hep-xsec");
    let dir = std::env::temp_dir().join(format!(
        "hep_xsec_import_sqrt_s_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let pmg_path = dir.join("pmg.txt");
    std::fs::write(
        &pmg_path,
        "dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag\n\
         410470 PhPy8EG_ttbar 729.77 0.54382 1.139756 0.048 -0.056 PowhegPythia8EvtGen e6337\n",
    )
    .unwrap();

    let gx_path = dir.join("genxsec.log");
    std::fs::write(
        &gx_path,
        "After filter: final cross section = 1.234e+02 +- 5.0e-01 pb\n",
    )
    .unwrap();

    let xsdb_path = dir.join("xsdb.json");
    std::fs::write(
        &xsdb_path,
        r#"[{"process_name":"TT_test","cross_section":833.9}]"#,
    )
    .unwrap();

    let susy_path = dir.join("susy.json");
    std::fs::write(
        &susy_path,
        r#"{"process_id":"gluino","parameters":[["m_gl"]],"data":{"1000":{"xsec_pb":0.325}}}"#,
    )
    .unwrap();

    for (subcmd, path) in [
        ("pmg", &pmg_path),
        ("genxsec", &gx_path),
        ("xsdb", &xsdb_path),
        ("susy-wg", &susy_path),
    ] {
        let out = Command::new(bin)
            .args(["import", subcmd, path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "import {subcmd} without --sqrt-s must fail loudly"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--sqrt-s"),
            "import {subcmd} error must mention --sqrt-s, got: {stderr}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diff_nonempty_whenever_hashes_differ() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_2L"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let base_lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    // (a) Uncertainty-only change
    let mut p_unc = base_lock.payload.clone();
    p_unc.samples.get_mut("TT_2L").unwrap().unc = Some(
        TheoryUnc::new(
            TotalRule::Given,
            Some(AsymRel::symmetric(0.09).unwrap()),
            BTreeMap::new(),
        )
        .unwrap(),
    );
    let lock_unc = LockFile::from_payload(p_unc).unwrap();

    // (b) Suppressed-lint-only change
    let mut p_sup = base_lock.payload.clone();
    p_sup.suppressed_lints.push(hep_xsec::SuppressedLint {
        code: "XS010".into(),
        rule: "PROVENANCE_INCOMPLETE".into(),
        sample: "TT_2L".into(),
        reason: "Audit suppression test".into(),
    });
    let lock_sup = LockFile::from_payload(p_sup).unwrap();

    // (c) Source metadata-only change
    let mut p_src = base_lock.payload.clone();
    p_src.sources.get_mut("PDG:2024").unwrap().revision = Some("rev2".into());
    let lock_src = LockFile::from_payload(p_src).unwrap();

    // (d) Pack digest-only change
    let mut p_dig = base_lock.payload.clone();
    p_dig.packs.get_mut("lhc-top@2026.12").unwrap().sha256 = "f".repeat(64);
    let lock_dig = LockFile::from_payload(p_dig).unwrap();

    for (label, other) in [
        ("unc-only", &lock_unc),
        ("suppressed-lint-only", &lock_sup),
        ("source-meta-only", &lock_src),
        ("pack-digest-only", &lock_dig),
    ] {
        assert_ne!(
            base_lock.lock_sha256, other.lock_sha256,
            "{label}: hashes must differ"
        );
        let d = diff_locks(&base_lock, other);
        assert!(
            !d.is_empty(),
            "{label}: diff must be non-empty whenever hashes differ"
        );
        let txt = d.format(DiffFormat::Text).unwrap();
        assert!(
            !txt.contains("No differences."),
            "{label}: text diff must never claim 'No differences.':\n{txt}"
        );
        let md = d.format(DiffFormat::Markdown).unwrap();
        assert!(
            !md.contains("No differences."),
            "{label}: markdown diff must never claim 'No differences.':\n{md}"
        );
    }
}

#[test]
fn export_marks_overridden_rows_and_factor_product_matches_xsec() {
    use hep_xsec::export::export_csv;

    let reg = hep_xsec::bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_Semilep"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_qq"]
multiplicity = 2.0
filter_eff = 0.85
k_ew = 0.99
generator = { xsec_pb = 340.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TT_Overridden"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[override]]
sample = "TT_Overridden"
set = { xsec_pb = 100.0 }
reason = "Benchmark anchor"
source = "ARC-2026"
"#,
    )
    .unwrap();

    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let payload: ExportPayload = serde_json::from_str(&export_json(&lock).unwrap()).unwrap();
    let by_name: BTreeMap<&str, _> = payload
        .samples
        .iter()
        .map(|r| (r.name.as_str(), r))
        .collect();

    // Overridden row: overridden=true, factors=None.
    let ov = by_name["TT_Overridden"];
    assert!(ov.overridden);
    assert_eq!(ov.override_reason.as_deref(), Some("Benchmark anchor"));
    assert!(ov.factors.is_none());
    assert_eq!(ov.xsec_pb, 100.0);

    // Non-overridden row: overridden=false, exact factor product matches xsec_pb!
    let clean = by_name["TT_Semilep"];
    assert!(!clean.overridden);
    let fac = clean
        .factors
        .as_ref()
        .expect("non-overridden row must emit factors");
    let prod = fac.sigma_pb * fac.br * fac.filter_eff * fac.multiplicity * fac.k_factor * fac.k_ew;
    assert!(
        (prod - clean.xsec_pb).abs() / clean.xsec_pb < 1e-12,
        "factor product {prod} disagrees with xsec_pb {}",
        clean.xsec_pb
    );

    // CSV reflects overridden flags accurately.
    let csv = export_csv(&lock).unwrap();
    let ov_line = csv
        .lines()
        .find(|l| l.starts_with("TT_Overridden,"))
        .unwrap();
    let clean_line = csv.lines().find(|l| l.starts_with("TT_Semilep,")).unwrap();
    assert!(ov_line.contains(",true,"));
    assert!(clean_line.contains(",false,"));
}

#[test]
fn typed_units_reject_invalid_serde_and_conversion_overflow() {
    use hep_xsec::Luminosity;

    assert!(serde_json::from_str::<CrossSection>(r#"{"pb": -5.0}"#).is_err());
    assert!(serde_json::from_str::<CrossSection>(r#"{"pb": 0.0}"#).is_err());
    assert!(matches!(
        CrossSection::from_mb(1e300),
        Err(XsecError::InvalidValue { .. })
    ));
    assert!(serde_json::from_str::<Luminosity>(r#"{"inv_pb": -10.0}"#).is_err());
    assert!(matches!(
        Luminosity::from_inv_fb(1e306),
        Err(XsecError::InvalidValue { .. })
    ));
}

#[test]
fn override_rejects_empty_metadata_and_lint_rejects_unknown_code() {
    let empty_reason = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
generator = { xsec_pb = 1.0, source = "gen", matching = "none" }
[[override]]
sample = "S1"
set = { xsec_pb = 2.0 }
reason = "   "
source = "ARC"
"#;
    assert!(AnalysisManifest::from_toml_str(empty_reason).is_err());

    let empty_source = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
generator = { xsec_pb = 1.0, source = "gen", matching = "none" }
[[override]]
sample = "S1"
set = { xsec_pb = 2.0 }
reason = "Valid reason"
source = ""
"#;
    assert!(AnalysisManifest::from_toml_str(empty_source).is_err());

    let unknown_lint = r#"
schema = "xsec-analysis/0"
[lint]
XS999 = "allow"
"#;
    assert!(AnalysisManifest::from_toml_str(unknown_lint).is_err());
}
