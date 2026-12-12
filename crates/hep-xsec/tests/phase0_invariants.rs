use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::export::{export_csv, export_json};
use hep_xsec::import::PmgDatabase;
use hep_xsec::{
    build_lock, AnalysisManifest, AsymRel, AxisScale, AxisSpec, CrossSection, Grid1D, GridDatum,
    InterpMethod, LintLevel, LintRule, LockFile, LockOptions, Luminosity, Pack, ProcessSumTerm,
    RectilinearGrid, SignedNormPolicy, SqrtSGeV, TheoryUnc, TotalRule, UncComponent, XsecError,
    XsecUnit,
};

fn no_tables(_: &str) -> Option<&'static str> {
    None
}

// ============================================================================
// Test 1: Canonical lock determinism (independent of input order & preserve_order)
// ============================================================================
#[test]
fn test_01_canonical_lock_determinism() {
    let reg = hep_xsec::bundled_registry().expect("bundled packs load cleanly");

    let toml_a = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTto2L2Nu_22EE"
dataset = "/TTto2L2Nu/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "TTtoLNu2Q_22EE"
dataset = "/TTtoLNu2Q/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_qq"]
multiplicity = 2.0
generator = { xsec_pb = 405.0, source = "genxsec", matching = "none" }
"#;

    // Reverse sample declaration order.
    let toml_b = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTtoLNu2Q_22EE"
dataset = "/TTtoLNu2Q/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_qq"]
multiplicity = 2.0
generator = { xsec_pb = 405.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TTto2L2Nu_22EE"
dataset = "/TTto2L2Nu/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
"#;

    let m_a = AnalysisManifest::from_toml_str(toml_a).unwrap();
    let m_b = AnalysisManifest::from_toml_str(toml_b).unwrap();

    let res_a = build_lock(&m_a, &reg, LockOptions::default()).unwrap();
    let res_b = build_lock(&m_b, &reg, LockOptions::default()).unwrap();

    assert_eq!(res_a.lint_report.denied_count(), 0);
    let json_a = res_a.lock.to_canonical_json().unwrap();
    let json_b = res_b.lock.to_canonical_json().unwrap();
    assert_eq!(
        json_a, json_b,
        "canonical lock bytes must be order-independent"
    );
    assert_eq!(res_a.lock.lock_sha256, res_b.lock.lock_sha256);
    // Pinned cross-build golden digest: proves byte-identity both with and without `serde_json/preserve_order`.
    assert_eq!(
        res_a.lock.lock_sha256,
        "39c2d29ac75b02b98972a0f54eb33038c6dd0ff7a062ee80111d332a7388d129"
    );

    // Verify B1 labelled factor decomposition on both locked samples.
    let u_2l = res_a.lock.payload.samples["TTto2L2Nu_22EE"]
        .unc
        .as_ref()
        .unwrap();
    assert_eq!(u_2l.total_rule, TotalRule::Quadrature);
    assert!(u_2l.given_total.is_none());
    assert_eq!(
        u_2l.components["br_w_to_lnu"].correlation.as_deref(),
        Some("pdg-br:w_to_lnu")
    );
    let u_lj = res_a.lock.payload.samples["TTtoLNu2Q_22EE"]
        .unc
        .as_ref()
        .unwrap();
    assert_eq!(u_lj.total_rule, TotalRule::Quadrature);
    assert_eq!(
        u_lj.components["br_w_to_lnu"].correlation.as_deref(),
        Some("pdg-br:w_to_lnu")
    );
    assert_eq!(
        u_lj.components["br_w_to_qq"].correlation.as_deref(),
        Some("pdg-br:w_to_qq")
    );

    // Round-trip SHA-256 verification & tamper detection.
    let parsed = LockFile::from_json_str(&json_a).unwrap();
    assert_eq!(parsed.lock_sha256, res_a.lock.lock_sha256);
    let tampered = json_a.replace("TTto2L2Nu_22EE", "TTto2L2Nu_TAMPER");
    assert!(matches!(
        LockFile::from_json_str(&tampered),
        Err(XsecError::InvalidLock(_))
    ));

    // Also confirm clean comment-free CSV and JSON export.
    let csv = export_csv(&res_a.lock).unwrap();
    assert!(!csv.lines().any(|l| l.trim_start().starts_with('#')));
    assert!(csv.starts_with("name,dataset,sqrt_s_tev,xsec_pb"));
    let exp_json = export_json(&res_a.lock).unwrap();
    assert!(exp_json.contains("\"schema\": \"xsec-export/0\""));
}

// ============================================================================
// Test 2: Pack golden values match value-as-printed transcriptions + required m_h
// ============================================================================
#[test]
fn test_02_pack_golden_values_and_required_mh() {
    #[derive(serde::Deserialize)]
    struct GoldenFile {
        golden: Vec<GoldenRow>,
    }
    #[derive(serde::Deserialize)]
    struct GoldenRow {
        pack: String,
        edition: String,
        process: String,
        sqrt_s_tev: f64,
        m_h: Option<f64>,
        printed: f64,
    }

    let golden_toml = hep_xsec_data::GOLDEN_VALUES_TOML;
    let gf: GoldenFile = toml::from_str(golden_toml).unwrap();
    assert!(gf.golden.len() >= 4);

    let reg = hep_xsec::bundled_registry().unwrap();
    for g in gf.golden {
        let mut params = BTreeMap::new();
        if let Some(mh) = g.m_h {
            params.insert("m_h".to_string(), mh);
        }
        let out = reg
            .lookup(
                &g.process,
                SqrtSGeV::from_tev(g.sqrt_s_tev).unwrap(),
                &params,
            )
            .unwrap();
        assert_eq!(out.pack.id, g.pack);
        assert_eq!(out.pack.edition, g.edition);
        assert_eq!(
            out.eval.xsec.pb().to_bits(),
            g.printed.to_bits(),
            "golden mismatch on {}@{}",
            g.process,
            g.edition
        );
    }

    // Higgs lookups MUST require explicit m_h (no silent default!).
    let err = reg
        .lookup(
            "lhc-higgs-wg:ggf",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &BTreeMap::new(),
        )
        .unwrap_err();
    assert!(matches!(err, XsecError::MissingParameter { param, .. } if param == "m_h"));

    // Explicit YR4 four-fermion BRs exist (never synthesized from H->ZZ * BR(Z->ll)^2).
    let (_, br_4e) = reg.resolve_br("lhc-higgs-wg:br_h_to_4e").unwrap();
    let mut p = BTreeMap::new();
    p.insert("m_h".to_string(), 125.09);
    let (v_4e, _) = br_4e.evaluate(&p).unwrap();
    assert_eq!(v_4e.to_bits(), 0.00003280_f64.to_bits());
}

// ============================================================================
// Test 3: Exact-node bit-identity under PCHIP, Linear, None, and N-D rectilinear
// ============================================================================
#[test]
fn test_03_exact_node_bit_identity() {
    let xs = vec![1000.0, 1200.0, 1400.0, 1600.0, 1800.0];
    let sigmas = [0.325388, 0.0856418, 0.0252977, 0.00810078, 0.00275561];
    let data: Vec<GridDatum> = sigmas
        .iter()
        .map(|&s| GridDatum {
            xsec: CrossSection::from_pb(s).unwrap(),
            unc: TheoryUnc::new(
                TotalRule::Given,
                Some(AsymRel::symmetric(0.10).unwrap()),
                BTreeMap::new(),
            )
            .unwrap(),
        })
        .collect();

    let axis = AxisSpec {
        name: "m_gluino".to_string(),
        unit: Some("GeV".to_string()),
        scale: AxisScale::Log,
    };

    for mode in [
        InterpMethod::Pchip,
        InterpMethod::Linear,
        InterpMethod::None,
    ] {
        let grid = Grid1D::new(axis.clone(), mode, xs.clone(), data.clone()).unwrap();
        for (&x, &expected) in xs.iter().zip(sigmas.iter()) {
            let res = grid.eval("gluino_pair", x).unwrap();
            assert!(res.exact_node);
            assert_eq!(
                res.xsec.pb().to_bits(),
                expected.to_bits(),
                "exact node must match bit-for-bit under mode {mode:?}"
            );
        }
    }

    // 2D rectilinear full tensor grid exact node hit + off-node multilinear check.
    let axes2d = vec![
        AxisSpec {
            name: "m1".into(),
            unit: Some("GeV".into()),
            scale: AxisScale::Log,
        },
        AxisSpec {
            name: "m2".into(),
            unit: Some("GeV".into()),
            scale: AxisScale::Linear,
        },
    ];
    let mk = |s: f64| GridDatum {
        xsec: CrossSection::from_pb(s).unwrap(),
        unc: TheoryUnc::zero(),
    };
    let pts = vec![
        (vec![100.0, 10.0], mk(10.0)),
        (vec![100.0, 20.0], mk(5.0)),
        (vec![200.0, 10.0], mk(2.5)),
        (vec![200.0, 20.0], mk(1.25)),
    ];
    let grid2d =
        RectilinearGrid::try_from_points("rect2d", axes2d, InterpMethod::Linear, &pts).unwrap();
    assert!(grid2d.is_complete_tensor());
    for (coords, datum) in &pts {
        let mut p = BTreeMap::new();
        p.insert("m1".into(), coords[0]);
        p.insert("m2".into(), coords[1]);
        let res = grid2d.eval("rect2d", &p).unwrap();
        assert!(res.exact_node);
        assert_eq!(res.xsec.pb().to_bits(), datum.xsec.pb().to_bits());
    }
    // Geometric midpoint (sqrt(100*200), 15.0) should hit exact geometric mean sqrt(10*1.25) = sqrt(12.5).
    let mut mid = BTreeMap::new();
    mid.insert("m1".into(), libm::sqrt(20000.0));
    mid.insert("m2".into(), 15.0);
    let mid_res = grid2d.eval("rect2d", &mid).unwrap();
    assert!(!mid_res.exact_node);
    assert!((mid_res.xsec.pb() - libm::sqrt(12.5)).abs() < 1e-12);
}

// ============================================================================
// Test 4: Interpolation accuracy (leave-every-other-node-out) & error estimate
// ============================================================================
#[test]
fn test_04_interpolation_accuracy_and_bounds() {
    // Representative steeply falling 13 TeV gluino-pair NNLO+NNLL curve (pb).
    let full_m = [
        1000.0, 1100.0, 1200.0, 1300.0, 1400.0, 1500.0, 1600.0, 1700.0, 1800.0, 1900.0, 2000.0,
    ];
    let full_s = [
        0.325388,
        0.163491,
        0.0856418,
        0.0460525,
        0.0252977,
        0.0141903,
        0.00810078,
        0.00470323,
        0.00275561,
        0.00163547,
        0.000981077,
    ];

    // Keep even indices (200 GeV spacing), predict odd indices (1100, 1300, 1500, 1700, 1900 GeV).
    let mut coarse_m = Vec::new();
    let mut coarse_d = Vec::new();
    for i in (0..full_m.len()).step_by(2) {
        coarse_m.push(full_m[i]);
        coarse_d.push(GridDatum {
            xsec: CrossSection::from_pb(full_s[i]).unwrap(),
            unc: TheoryUnc::new(
                TotalRule::Given,
                Some(AsymRel::symmetric(0.12).unwrap()),
                BTreeMap::new(),
            )
            .unwrap(),
        });
    }

    let axis = AxisSpec {
        name: "m_gluino".into(),
        unit: Some("GeV".into()),
        scale: AxisScale::Log,
    };
    let pchip = Grid1D::new(
        axis.clone(),
        InterpMethod::Pchip,
        coarse_m.clone(),
        coarse_d.clone(),
    )
    .unwrap();
    let linear = Grid1D::new(axis, InterpMethod::Linear, coarse_m, coarse_d).unwrap();

    for i in (1..full_m.len()).step_by(2) {
        let res_p = pchip.eval("gluino_pair", full_m[i]).unwrap();
        let res_l = linear.eval("gluino_pair", full_m[i]).unwrap();
        let rel_err_p = (res_p.xsec.pb() - full_s[i]).abs() / full_s[i];
        let rel_err_l = (res_l.xsec.pb() - full_s[i]).abs() / full_s[i];
        assert!(
            rel_err_p < 0.01,
            "PCHIP error at {} GeV too large: {:.4}%",
            full_m[i],
            rel_err_p * 100.0
        );
        assert!(
            rel_err_p <= rel_err_l,
            "PCHIP ({rel_err_p:.5}) should match or beat linear ({rel_err_l:.5}) at {} GeV",
            full_m[i]
        );
        // Free |pchip - linear| error estimate must be finite and >= 0 and bound PCHIP error comfortably.
        let est = res_p.interp_err_pb.unwrap();
        assert!(est > 0.0);
        assert!(
            (res_p.xsec.pb() - full_s[i]).abs() <= est,
            "error estimate {est} should bound true PCHIP error at {} GeV",
            full_m[i]
        );
    }

    // Strict out-of-bounds refusal.
    assert!(matches!(
        pchip.eval("gluino_pair", 950.0),
        Err(XsecError::OutOfBounds { .. })
    ));
    assert!(matches!(
        pchip.eval("gluino_pair", 2050.0),
        Err(XsecError::OutOfBounds { .. })
    ));
}

// ============================================================================
// Test 5: Double-count detection matrix (`includes` vs. applied factors)
// ============================================================================
#[test]
fn test_05_double_count_detection_matrix() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // Every overlapping pair MUST fire XS003 DOUBLE_COUNTED_FACTOR (Deny).
    let overlap_cases = [
        (
            "br_overlap",
            r#"includes = ["br:W->lnu"]"#,
            r#"br = ["pdg-br:w_to_lnu"]"#,
        ),
        (
            "filter_overlap",
            r#"includes = ["filter_eff"]"#,
            r#"filter_eff = 0.5"#,
        ),
        (
            "mult_overlap",
            r#"includes = ["multiplicity"]"#,
            r#"multiplicity = 2.0"#,
        ),
        (
            "k_overlap",
            r#"includes = ["k_factor"]"#,
            r#"k_factor = 1.2"#,
        ),
        ("ew_overlap", r#"includes = ["ew"]"#, r#"k_ew = 0.95"#),
    ];

    for (label, inc_line, applied_line) in overlap_cases {
        let toml = format!(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "{label}"
{applied_line}
generator = {{ xsec_pb = 10.0, source = "genxsec", matching = "none", {inc_line} }}
"#
        );
        let manifest = AnalysisManifest::from_toml_str(&toml).unwrap();
        let out = build_lock(&manifest, &reg, LockOptions::default()).unwrap();
        assert!(
            out.lint_report.has_rule(LintRule::DoubleCountedFactor),
            "case '{label}' must trigger XS003 DOUBLE_COUNTED_FACTOR"
        );
        assert!(out.lint_report.denied_count() >= 1);
    }

    // Disjoint pair MUST pass with 0 denied diagnostics.
    let disjoint = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "disjoint_ok"
k_factor = 1.2
filter_eff = 0.8
generator = { xsec_pb = 10.0, source = "genxsec", matching = "none", includes = ["br:W->lnu"] }
"#;
    let m_ok = AnalysisManifest::from_toml_str(disjoint).unwrap();
    let out_ok = build_lock(&m_ok, &reg, LockOptions::default()).unwrap();
    assert_eq!(out_ok.lint_report.denied_count(), 0);

    // Theory-anchored process with `ew = "included:multiplicative"` (ggF) + user `k_ew` MUST fire XS003.
    let ew_theory = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggf_double_ew"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
k_ew = 1.05
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }
"#;
    let m_ew = AnalysisManifest::from_toml_str(ew_theory).unwrap();
    let out_ew = build_lock(&m_ew, &reg, LockOptions::default()).unwrap();
    assert!(out_ew.lint_report.has_rule(LintRule::DoubleCountedFactor));
}

// ============================================================================
// Test 6: Unmatched POWHEG LHE passes; matched MLM/FxFx LHE is refused
// ============================================================================
#[test]
fn test_06_unmatched_lhe_passes_matched_refused() {
    let reg = hep_xsec::bundled_registry().unwrap();

    let powheg_ok = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_powheg"
generator = { xsec_pb = 730.0, source = "lhe", matching = "none", lhe_level = true }
"#;
    let out_ok = build_lock(
        &AnalysisManifest::from_toml_str(powheg_ok).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(!out_ok.lint_report.has_rule(LintRule::RawLheNormalization));
    assert_eq!(out_ok.lint_report.denied_count(), 0);

    for scheme in ["mlm", "fxfx", "ckkw"] {
        let bad = format!(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "VJets_{scheme}"
generator = {{ xsec_pb = 60000.0, source = "lhe", matching = "{scheme}", lhe_level = true }}
"#
        );
        let out_bad = build_lock(
            &AnalysisManifest::from_toml_str(&bad).unwrap(),
            &reg,
            LockOptions::default(),
        )
        .unwrap();
        assert!(
            out_bad.lint_report.has_rule(LintRule::RawLheNormalization),
            "matching={scheme} with lhe_level=true must trigger XS009"
        );
        assert!(
            out_bad.lint_report.denied_count() >= 1,
            "XS009 must be Deny when matching != none"
        );
    }
}

// ============================================================================
// Test 7: Independent witness catches 1000x HH4b typo & missing Higgs BR
// ============================================================================
#[test]
fn test_07_witness_catches_hh4b_typo_and_missing_br() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // (a) HH4b live 1000x typo: effective 4729 pb vs generator witness 4.729 pb -> implied_k = 1000!
    // Plus opt-in [[family]] catches the monotonicity violation cleanly.
    let hh4b_typo = r#"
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
    let out_hh = build_lock(
        &AnalysisManifest::from_toml_str(hh4b_typo).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(out_hh.lint_report.has_rule(LintRule::ImpliedKImplausible));
    assert!(out_hh.lint_report.has_rule(LintRule::MonotonicityOutlier));

    // (b) Missing Higgs BR bug (inclusive 52.17 pb bound to an exclusive 4l dataset whose witness is 0.014 pb).
    let missing_br = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "GluGluHto2Zto4L"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 0.01406, source = "genxsec", matching = "none" }
"#;
    let out_br = build_lock(
        &AnalysisManifest::from_toml_str(missing_br).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(
        out_br.lint_report.has_rule(LintRule::ImpliedKImplausible),
        "missing BR (~3700x implied_k) must be flagged by XS008 with zero name heuristics"
    );
}

// ============================================================================
// Test 8: Override compare-and-swap (`expect`) & unused override guard
// ============================================================================
#[test]
fn test_08_override_compare_and_swap_and_unused_guard() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // Stale `expect` fails with XS006 OVERRIDE_BASE_DRIFT; unmatched override fails with XS007 UNUSED_OVERRIDE.
    let bad = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "MySample"
generator = { xsec_pb = 100.0, source = "genxsec", matching = "none" }

[[override]]
sample = "MySample"
set    = { xsec_pb = 120.0 }
expect = { xsec_pb = 95.0 }
reason = "Stale expect value test"
source = "Audit log"

[[override]]
sample = "TypoSampleName"
set    = { xsec_pb = 1.0 }
reason = "Unused override test"
source = "Audit log"
"#;
    let out = build_lock(
        &AnalysisManifest::from_toml_str(bad).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(out.lint_report.has_rule(LintRule::OverrideBaseDrift));
    assert!(out.lint_report.has_rule(LintRule::UnusedOverride));
    assert_eq!(out.lint_report.denied_count(), 2);

    // Matching `expect` passes cleanly.
    let good = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "MySample"
generator = { xsec_pb = 100.0, source = "genxsec", matching = "none" }

[[override]]
sample = "MySample"
set    = { xsec_pb = 120.0 }
expect = { xsec_pb = 100.0 }
reason = "Verified NNLO update"
source = "Audit log"
"#;
    let out_ok = build_lock(
        &AnalysisManifest::from_toml_str(good).unwrap(),
        &reg,
        LockOptions::default(),
    )
    .unwrap();
    assert_eq!(out_ok.lint_report.denied_count(), 0);
    assert_eq!(out_ok.lock.payload.samples["MySample"].xsec_pb, Some(120.0));
}

// ============================================================================
// Test 9: Alias ambiguity across packs & glob routing ambiguity
// ============================================================================
#[test]
fn test_09_alias_and_routing_ambiguity() {
    let mut reg = hep_xsec::bundled_registry().unwrap();
    // Mount a second pack defining the same alias `order:tt` at 13.6 TeV.
    let colliding_pack_toml = r#"
schema  = "xsec-pack/0"
id      = "custom-top"
edition = "2026.01"
license = "CC-BY-4.0"

[[source]]
key = "Custom:2026"

[[process]]
id         = "ttbar_alt"
aliases    = ["order:tt"]
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
source     = "Custom:2026"
unit       = "pb"
value      = 920.0
"#;
    reg.mount(Pack::from_toml_str(colliding_pack_toml, no_tables).unwrap())
        .unwrap();
    let alias_err = reg.check_alias_uniqueness().unwrap_err();
    match alias_err {
        XsecError::AmbiguousAlias { alias, candidates } => {
            assert_eq!(alias, "order:tt");
            assert_eq!(
                candidates,
                vec![
                    "custom-top:ttbar_alt".to_string(),
                    "lhc-top:ttbar".to_string()
                ]
            );
        }
        other => panic!("expected AmbiguousAlias, got {other:?}"),
    }

    // Two globs matching the same sample trigger XS004 ROUTING_AMBIGUITY listing both rules.
    let clean_reg = hep_xsec::bundled_registry().unwrap();
    let ambig_routes = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[route]]
pattern = "TT*"
process = "lhc-top:ttbar"

[[route]]
pattern = "*2L2Nu*"
process = "lhc-top:ttbar"

[[sample]]
name = "TTto2L2Nu_22EE"
generator = { xsec_pb = 923.6, source = "genxsec", matching = "none" }
"#;
    let out = build_lock(
        &AnalysisManifest::from_toml_str(ambig_routes).unwrap(),
        &clean_reg,
        LockOptions::default(),
    )
    .unwrap();
    assert!(out.lint_report.has_rule(LintRule::RoutingAmbiguity));
    let diag = out
        .lint_report
        .diagnostics
        .iter()
        .find(|d| d.code == LintRule::RoutingAmbiguity.code())
        .unwrap();
    assert_eq!(diag.level, LintLevel::Deny);
    assert!(diag.message.contains("TT*") && diag.message.contains("*2L2Nu*"));
}

// ============================================================================
// Test 10: ATLAS PMGxsecDB parser preserves duplicate DSIDs (by e-tag) & 7-digit DSIDs
// ============================================================================
#[test]
fn test_10_atlas_pmg_parser_preserves_duplicate_dsids() {
    let pmg_fixture = r#"
# ATLAS PMGxsecDB_mc23.txt sample fixture (9 whitespace-delimited columns, pb)
dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag
410470 PhPy8EG_A14_ttbar_hdamp258p75_nonallhad 729.77 0.54382 1.139756 0.048 -0.056 PowhegPythia8EvtGen e6337
410470 PhPy8EG_A14_ttbar_hdamp258p75_nonallhad 831.76 0.54382 1.000000 0.048 -0.056 PowhegPythia8EvtGen e8514
601229 PhPy8EG_A14_ttbar_hdamp258p75_SingleLep 762.10 0.43840 1.211900 0.035 -0.043 PowhegPythia8EvtGen e8453
9000123 Valid7Digit_Example_TestDSID 12.345 1.0 1.05 0.02 -0.02 Sherpa e9001
"#;
    let db = PmgDatabase::parse_str(pmg_fixture).unwrap();
    assert_eq!(db.len(), 4);

    // Duplicate DSID 410470 MUST NOT collapse across e6337 and e8514!
    let dups = db.by_dsid(410470);
    assert_eq!(dups.len(), 2);
    let r_old = db.get(410470, "e6337").unwrap();
    let r_new = db.get(410470, "e8514").unwrap();
    assert!((r_old.cross_section.pb() - 729.77).abs() < 1e-12);
    assert!((r_new.cross_section.pb() - 831.76).abs() < 1e-12);
    assert!((r_old.rel_uncert_down - 0.056).abs() < 1e-12); // normalized to positive magnitude

    // Sample effective cross section = crossSection * kFactor * genFiltEff.
    let eff = r_old.sample_xsec().unwrap();
    assert!((eff.pb() - (729.77 * 0.54382 * 1.139756)).abs() < 1e-9);

    // 7-digit DSID preserved cleanly.
    let r7 = db.get(9000123, "e9001").unwrap();
    assert!((r7.cross_section.pb() - 12.345).abs() < 1e-12);
}

// ============================================================================
// Test 11: Uncertainty algebra (correlated W+H + W-H linear sum, HH linear rule, asymmetric lnN)
// ============================================================================
#[test]
fn test_11_uncertainty_algebra() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let mut mh = BTreeMap::new();
    mh.insert("m_h".into(), 125.0);
    let wph = reg
        .lookup("lhc-higgs-wg:wph", SqrtSGeV::from_tev(13.6).unwrap(), &mh)
        .unwrap();
    let wmh = reg
        .lookup("lhc-higgs-wg:wmh", SqrtSGeV::from_tev(13.6).unwrap(), &mh)
        .unwrap();

    // Shared WH scale correlation tag adds linearly -> identical relative 0.7% down / 0.4% up!
    let terms = [
        ProcessSumTerm {
            pack_id: &wph.pack.id,
            xsec: wph.eval.xsec,
            unc: &wph.eval.unc,
        },
        ProcessSumTerm {
            pack_id: &wmh.pack.id,
            xsec: wmh.eval.xsec,
            unc: &wmh.eval.unc,
        },
    ];
    let (sum_xsec, sum_unc) = TheoryUnc::sum_processes(&terms, &BTreeSet::new()).unwrap();
    assert!((sum_xsec.pb() - (0.8889 + 0.5677)).abs() < 1e-12);
    let scale_comp = &sum_unc.components["scale"];
    assert!((scale_comp.down - 0.007).abs() < 1e-12);
    assert!((scale_comp.up - 0.004).abs() < 1e-12);

    // Cross-pack sum without explicit correlation declaration fails loudly.
    let unc_untagged = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([("scale".into(), UncComponent::new(0.05, 0.04, None).unwrap())]),
    )
    .unwrap();
    let cross_terms = [
        ProcessSumTerm {
            pack_id: "pack-a",
            xsec: CrossSection::from_pb(10.0).unwrap(),
            unc: &unc_untagged,
        },
        ProcessSumTerm {
            pack_id: "pack-b",
            xsec: CrossSection::from_pb(5.0).unwrap(),
            unc: &unc_untagged,
        },
    ];
    assert!(matches!(
        TheoryUnc::sum_processes(&cross_terms, &BTreeSet::new()),
        Err(XsecError::UncorrelatedCrossPackSum { .. })
    ));

    // HH linear rule reproduces quoted +7.26% / -21.04% and Combine lnN stays asymmetric.
    let hh_unc = TheoryUnc::new(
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
    let tot = hh_unc.total().unwrap();
    assert!((tot.up - 0.0726).abs() < 1e-12);
    assert!((tot.down - 0.2104).abs() < 1e-12);
    let (k_dn, k_up) = hh_unc.to_combine_lnn().unwrap();
    assert!((k_dn - 0.7896).abs() < 1e-12);
    assert!((k_up - 1.0726).abs() < 1e-12);

    // Declaring pdf_alphas alongside pdf is a validation error.
    let bad_pdf = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([
            ("pdf".into(), UncComponent::new(0.02, 0.02, None).unwrap()),
            (
                "pdf_alphas".into(),
                UncComponent::new(0.03, 0.03, None).unwrap(),
            ),
        ]),
    );
    assert!(matches!(bad_pdf, Err(XsecError::InvalidUncertainty(_))));
}

// ============================================================================
// Test 12: Unit safety, strict schema validation & signed interference guard
// ============================================================================
#[test]
fn test_12_unit_safety_and_strict_schema() {
    // Dimensional cancellation across Mb / Nb / Pb / Fb.
    let lumi_fb = Luminosity::from_inv_fb(1.0).unwrap();
    let lumi_pb = Luminosity::from_inv_pb(1.0).unwrap();
    assert!(
        (lumi_fb
            .expected_yield(CrossSection::from_pb(1.0).unwrap())
            .unwrap()
            - 1000.0)
            .abs()
            < 1e-12
    );
    assert!(
        (lumi_fb
            .expected_yield(CrossSection::from_fb(1.0).unwrap())
            .unwrap()
            - 1.0)
            .abs()
            < 1e-12
    );
    assert!(
        (lumi_pb
            .expected_yield(CrossSection::from_nb(1.0).unwrap())
            .unwrap()
            - 1000.0)
            .abs()
            < 1e-12
    );
    assert!((CrossSection::from_mb(1.0).unwrap().pb() - 1.0e9).abs() < 1e-3);

    // Non-positive and non-finite strictly-positive values are rejected.
    assert!(CrossSection::from_pb(0.0).is_err());
    assert!(CrossSection::from_pb(-2.5).is_err());
    assert!(CrossSection::from_pb(f64::NAN).is_err());

    // Passing GeV instead of TeV to SqrtSGeV is rejected loudly.
    assert!(matches!(
        SqrtSGeV::from_tev(13600.0),
        Err(XsecError::InvalidSqrtS { .. })
    ));

    // Signed interference refuses standard expected_yield() and requires explicit SignedNormPolicy.
    let signed = CrossSection::from_unit_signed(-0.042, XsecUnit::Pb).unwrap();
    assert!(matches!(
        lumi_fb.expected_yield(signed),
        Err(XsecError::SignedNormalizationRequired)
    ));
    assert!(
        (lumi_fb.expected_yield_signed(signed, SignedNormPolicy::AlgebraicSigned) + 42.0).abs()
            < 1e-12
    );
    assert!(
        (lumi_fb.expected_yield_signed(signed, SignedNormPolicy::AbsoluteMagnitude) - 42.0).abs()
            < 1e-12
    );

    // Strict pack schema rejects unknown fields, while allowing `x-*` extensions.
    let unknown_field = r#"
schema  = "xsec-pack/0"
id      = "test-pack"
edition = "2026.01"
license = "CC-BY-4.0"
typo_key = "should fail"
"#;
    assert!(matches!(
        Pack::from_toml_str(unknown_field, no_tables),
        Err(XsecError::InvalidPack { .. })
    ));

    let with_extension = r#"
schema  = "xsec-pack/0"
id      = "test-pack"
edition = "2026.01"
license = "CC-BY-4.0"
x-note  = "custom extension allowed"
"#;
    let parsed = Pack::from_toml_str(with_extension, no_tables).unwrap();
    assert!(parsed.extensions.contains_key("x-note"));
}

// ============================================================================
// Pre-Tag v0.2.0 Hardening Regression Tests (B1, M4, 3-node PCHIP, M11, M1 lock)
// ============================================================================

#[test]
fn b1_product_factors_variance_invariant_across_all_bundled_processes_and_brs() {
    use hep_xsec::{ProcessGrid, UncFactor, UncFactorRole};

    let reg = hep_xsec::bundled_registry().unwrap();
    let mut proc_samples: Vec<(String, TheoryUnc)> = Vec::new();
    let mut br_samples: Vec<(String, TheoryUnc)> = Vec::new();

    for pack in reg.mounted_packs() {
        for proc in &pack.processes {
            let params = match &proc.grid {
                ProcessGrid::Scalar(_) => BTreeMap::new(),
                ProcessGrid::Grid1D(g) => BTreeMap::from([(g.axis.name.clone(), g.nodes_x()[0])]),
                _ => continue,
            };
            let eval = proc.evaluate(&params).unwrap();
            let entry_ref = format!("{}@{}:{}", pack.id, pack.edition, proc.id.slug);
            proc_samples.push((entry_ref, eval.unc));
        }
        for br in &pack.branching_ratios {
            let params = match &br.value {
                hep_xsec::process::BranchingRatioGrid::Scalar { .. } => BTreeMap::new(),
                hep_xsec::process::BranchingRatioGrid::Grid1D { axis, nodes_x, .. } => {
                    BTreeMap::from([(axis.name.clone(), nodes_x[0])])
                }
                _ => BTreeMap::new(),
            };
            let (_, unc) = br.evaluate(&params).unwrap();
            let entry_ref = format!("{}@{}:{}", pack.id, pack.edition, br.id.slug);
            br_samples.push((entry_ref, unc));
        }
    }

    assert!(!proc_samples.is_empty() && !br_samples.is_empty());

    let mut pairs_checked = 0usize;
    for (p_ref, p_unc) in &proc_samples {
        let p_tot = p_unc.total().unwrap();
        for (b_ref, b_unc) in &br_samples {
            let b_tot = b_unc.total().unwrap();
            let prod = TheoryUnc::product_factors(&[
                UncFactor::new(UncFactorRole::Anchor, Some(p_ref.as_str()), p_unc),
                UncFactor::new(UncFactorRole::Br, Some(b_ref.as_str()), b_unc),
            ])
            .unwrap_or_else(|e| panic!("product_factors failed for {p_ref} x {b_ref}: {e}"));

            assert_eq!(prod.total_rule, TotalRule::Quadrature);
            assert!(prod.given_total.is_none());

            let exp_dn = libm::sqrt(p_tot.down * p_tot.down + b_tot.down * b_tot.down);
            let exp_up = libm::sqrt(p_tot.up * p_tot.up + b_tot.up * b_tot.up);
            let got = prod.total().unwrap();
            assert!(
                (got.down - exp_dn).abs() <= 1e-12,
                "{p_ref} x {b_ref}: down mismatch {} vs {exp_dn}",
                got.down
            );
            assert!(
                (got.up - exp_up).abs() <= 1e-12,
                "{p_ref} x {b_ref}: up mismatch {} vs {exp_up}",
                got.up
            );
            pairs_checked += 1;
        }
    }
    assert!(pairs_checked > 500);

    // Residual key collision MUST return InvalidUncertainty (never silently merge).
    let u = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([("scale".into(), UncComponent::new(0.05, 0.04, None).unwrap())]),
    )
    .unwrap();
    let err = TheoryUnc::product_factors(&[
        UncFactor::anchor(Some("pack-a:p1"), &u),
        UncFactor::anchor(Some("pack-b:p2"), &u),
    ])
    .unwrap_err();
    assert!(matches!(err, XsecError::InvalidUncertainty(_)));

    // Empty / whitespace-only sample name MUST be rejected by `build_lock` (never writes unreadable lock).
    let empty_name_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "   "
process = "lhc-top:ttbar"
"#;
    let m_empty = AnalysisManifest::from_toml_str(empty_name_toml).unwrap();
    assert!(matches!(
        build_lock(&m_empty, &reg, LockOptions::default()),
        Err(XsecError::InvalidAnalysis(_))
    ));
}

#[test]
fn m4_signed_linear_grid_and_3node_pchip_and_m11_resealed_lock_rejection() {
    use hep_xsec::{ExplainReport, PackRegistry};

    // 1. M4: Signed linear grid `[-0.5, 2.0, 5.0, 3.0]` at `m = [100, 200, 300, 400]`, query `m = 250`.
    let signed_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "m4-signed"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "M4Signed:2026"
arxiv = "2601.00044"
[[process]]
id = "signed_curve"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "M4Signed:2026"
origin = { kind = "transcribed", locator = "Table 1", printed = "grid" }
unit = "pb"
signed = true
axes = [{ name = "m", unit = "GeV", scale = "linear" }]
interp = "linear"
columns = ["m", "xsec"]
points = [
  [100.0, -0.5],
  [200.0,  2.0],
  [300.0,  5.0],
  [400.0,  3.0],
]
"#,
        no_tables,
    )
    .unwrap();
    let mut reg = PackRegistry::new();
    reg.mount(signed_pack).unwrap();

    let params = BTreeMap::from([("m".to_string(), 250.0)]);
    let out = reg
        .lookup(
            "m4-signed:signed_curve",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &params,
        )
        .unwrap();
    assert!((out.eval.xsec.pb() - 3.5).abs() < 1e-12);
    assert!(out.eval.xsec.is_signed());

    let rep = reg
        .explain_process(
            "m4-signed:signed_curve",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &params,
        )
        .unwrap();
    assert_eq!(rep.value.to_bits(), 3.5_f64.to_bits());
    assert_eq!(rep.check_recomputed.to_bits(), 3.5_f64.to_bits());
    assert!(rep.check_exact);
    let txt = rep.render_text();
    assert!(
        txt.contains("(1 - 0.500000) * 2 + 0.500000 * 5"),
        "expected linear signed formula in explain text:\n{txt}"
    );
    assert!(txt.contains("(EXACT, rel_diff=0.00e0)"));

    // Also verify offline lockfile explain on the same signed linear deferred sample!
    let m_signed = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Signed250"
process = "m4-signed:signed_curve"
params = { m = 250.0 }
"#,
    )
    .unwrap();
    let lock_signed = build_lock(&m_signed, &reg, LockOptions::default())
        .unwrap()
        .lock;
    let rep_off = lock_signed.payload.samples["Signed250"]
        .explain(&lock_signed, None)
        .unwrap();
    assert_eq!(rep_off.value.to_bits(), 3.5_f64.to_bits());
    assert!(rep_off
        .render_text()
        .contains("(1 - 0.500000) * 2 + 0.500000 * 5"));

    // 2. 3-node PCHIP computes true Fritsch-Carlson cubic Hermite slopes (threshold lowered to n >= 3).
    let axis = AxisSpec {
        name: "m_x".into(),
        unit: Some("GeV".into()),
        scale: AxisScale::Linear,
    };
    let mk_d = |v: f64| GridDatum {
        xsec: CrossSection::from_pb(v).unwrap(),
        unc: TheoryUnc::zero(),
    };
    let grid3 = Grid1D::new(
        axis.clone(),
        InterpMethod::Pchip,
        vec![100.0, 200.0, 300.0],
        vec![mk_d(10.0), mk_d(4.0), mk_d(1.0)],
    )
    .unwrap();
    let slopes3 = grid3
        .pchip_slopes()
        .expect("3-node PCHIP must compute Fritsch-Carlson slopes");
    assert_eq!(slopes3.len(), 3);
    assert!(slopes3.iter().all(|s| s.is_finite() && *s < 0.0));
    let ev3 = grid3.eval("pchip3", 150.0).unwrap();
    assert!(!ev3.exact_node);
    assert!(ev3.interp_err_pb.is_some());
    let rep3 = ExplainReport::from_derivation(
        "pchip3",
        Some(13.6),
        ev3.provenance,
        None,
        BTreeMap::new(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    assert!(rep3.check_exact);
    assert!(rep3.render_text().contains("[pchip, linear;"));

    // 2-node PCHIP falls back to log-linear with `<3-node` label.
    let grid2 = Grid1D::new(
        axis,
        InterpMethod::Pchip,
        vec![100.0, 200.0],
        vec![mk_d(10.0), mk_d(4.0)],
    )
    .unwrap();
    assert!(grid2.pchip_slopes().is_none());
    let ev2 = grid2.eval("pchip2", 150.0).unwrap();
    assert_eq!(ev2.interp_err_pb, None);
    let rep2 = ExplainReport::from_derivation(
        "pchip2",
        Some(13.6),
        ev2.provenance,
        None,
        BTreeMap::new(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    assert!(rep2
        .render_text()
        .contains("linear (pchip <3-node fallback)"));

    // 3. M11: Resealed inconsistent lockfile (`xsec_pb != prod(terms)`) rejected at `from_json_str`!
    let bundled = hep_xsec::bundled_registry().unwrap();
    let m_ok = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_2L"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
"#,
    )
    .unwrap();
    let lock_ok = build_lock(&m_ok, &bundled, LockOptions::default())
        .unwrap()
        .lock;
    let mut bad_payload = lock_ok.payload.clone();
    bad_payload.samples.get_mut("TT_2L").unwrap().xsec_pb = Some(999.0);
    let resealed_bad = LockFile::from_payload(bad_payload).unwrap();
    let resealed_json = resealed_bad.to_canonical_json().unwrap();
    let err_m11 = LockFile::from_json_str(&resealed_json).unwrap_err();
    assert!(
        matches!(err_m11, XsecError::InvalidLock(_)),
        "resealed inconsistent lock must fail with InvalidLock, got {err_m11:?}"
    );
}
