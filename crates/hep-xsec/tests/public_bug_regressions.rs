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

use std::collections::BTreeMap;

use hep_xsec::diff::{diff_locks, DiffFormat};
use hep_xsec::import::{campaign_matches, check_table_str, TableFormat};
use hep_xsec::{
    build_lock, AnalysisManifest, LintLevel, LintRule, LockFile, LockOptions, PyhfNormSys,
    TheoryUnc, TotalRule, UncComponent, XsecError,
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
