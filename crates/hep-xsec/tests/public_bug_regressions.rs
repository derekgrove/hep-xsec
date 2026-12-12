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
//!    (`PDF4LHC21_40_pdfas`, `m_top = 172.5 GeV`) with `lhc-top:ttw` (`NNPDF3.1-luxqed`,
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
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 0.031676, source = "genxsec", matching = "none" }

[[sample]]
name = "GluGluHto4L_pure"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 0.00653, source = "genxsec", matching = "none" }

[[sample]]
name = "GluGluHtoGG_missing_br"
process = "lhc-higgs-wg:ggf"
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
            r#"process = "lhc-top:tttt"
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
    // lhc-top:ttw (NNPDF3.1-luxqed, m_top=173.2 GeV) at 13.0 TeV MUST trigger XS016!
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
process = "lhc-top:ttw"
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
process = "lhc-higgs-wg:ggf"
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

    // (a) bbH (TotalRule::Given, ~24% down / ~20% up, empty components) x br_h_to_bb (components):
    // MUST preserve bbH's ~24% uncertainty rather than silently dropping it!
    let bbh = reg.lookup("lhc-higgs-wg:bbh", e13, &mh125).unwrap();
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

    // (b) `ggf + bbh` at 13.0 TeV: empty-component `TotalRule::Given` (`bbh`) is NOT zeroed!
    let mh125 = BTreeMap::from([("m_h".to_string(), 125.0)]);
    let ggf = reg.lookup("lhc-higgs-wg:ggf", e13, &mh125).unwrap();
    let bbh = reg.lookup("lhc-higgs-wg:bbh", e13, &mh125).unwrap();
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
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.045 }
br = ["lhc-higgs-wg:br_h_to_gamgam"]
filter_eff = 0.5
generator = { xsec_pb = 0.059, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_offnode_overridden"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.045 }
generator = { xsec_pb = 99.0, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_4l_cms_125p38"
process = "lhc-higgs-wg:ggf"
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
    assert!(tex.contains("99.00"));
    let tex_exact = export_table(&res.lock, &LatexOptions::default()).unwrap();
    assert!(tex_exact.contains("99.00"));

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

    // (a) [R-M2] Multi-campaign Run 3 (Summer22 + Summer22EE) exclusive ttbar MUST NOT false-fire XS012!
    let multi_camp = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
packs = ["lhc-top@2022.07", "pdg-br"]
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
    let res_mc = build_lock(
        &multi_camp,
        &reg,
        LockOptions {
            strict: true,
            ..LockOptions::default()
        },
    )
    .unwrap();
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
