//! # Public Physics Self-Consistency & Cross-Check Suite
//!
//! Independent physics and numerical audits verifiable offline by any physicist or ARC referee:
//!
//! 1. **PDG Branching-Ratio Closure (`pdg-br@2026`):**
//!    - W, Z, and tau partial branching ratios close to `1.000` within combined uncertainties.
//!    - Exclusive `ttbar` decay channels close to `1.000`, plus an explicit quantitative proof
//!      of the classic `+4.7%` dilepton `ttbar` bias caused by using LO `1/9` instead of PDG
//!      `BR(W -> l nu, 1 flavor) = 0.1086`.
//! 2. **LHCHWG Self-Consistency (`lhc-higgs-wg@yr4` & `@interim-2024`):**
//!    - `W+H + W-H = WH` at 13.0 TeV and 13.6 TeV with exact linear correlated scale
//!      uncertainty aggregation via `TheoryUnc::sum_processes`.
//!    - Quantitative proof of the `~+10%` constructive Pauli identical-fermion interference in
//!      `H -> 4e` relative to naive `BR(H -> ZZ) * BR(Z -> ee)^2`, contrasted with `H -> 2e2mu`
//!      (`~1.00x`), demonstrating why `hep-xsec` tabulates explicit YR4 four-fermion BRs.
//!    - Smoothness and monotonicity across `m_H in [120, 130] GeV` on YR4 production grids,
//!      exact node recovery, and strict `m_h` enforcement on both cross sections and Higgs BRs.
//! 3. **Interpolation, N-D Grids & SUSY-WG Importer Verification:**
//!    - Leave-every-other-node-out accuracy (`< 1%` PCHIP error bounded by `|PCHIP - linear|`)
//!      on both colored (gluino-pair) and electroweakino (EWKino) SUSY cross-section curves.
//!    - Exact-node bit-identity under `Pchip`, `Linear`, `None`, and 2D rectilinear grids,
//!      strict `OutOfBounds` refusal, and missing-corner `OutOfSupport` guards.
//!    - `susy-wg` importer parity for `'110p0'` keys, all three `fuenfundachtzig/xsec`
//!      uncertainty schemas, depth-inferred missing `parameters`, and `HEPi` multi-order JSON.
//! 4. **Three-Format Pipeline Invariant for ATLAS PMG, CMS `GenXSecAnalyzer` & CMS XSDB:**
//!    - Full `import -> xsec-pack/0 -> Pack::from_toml_str -> build_lock` round-trip audits.

use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::import::{
    campaign_matches, import_susy_wg_json, parse_xsdb_json, GenXSecReport, PmgDatabase,
    SusyWgFormat,
};
use hep_xsec::{
    build_lock, AnalysisManifest, AsymRel, AxisScale, AxisSpec, CrossSection, Grid1D, GridDatum,
    IncludeKind, IncludeTag, InterpMethod, LockOptions, MatchingScheme, Pack, PackRegistry,
    ProcessGrid, ProcessSumTerm, RectilinearGrid, SqrtSGeV, TheoryUnc, TotalRule, XsecError,
};

const PMG_FIXTURE: &str = include_str!("fixtures/pmg_synthetic_campaigns.txt");
const GENXSEC_FXFX_FIXTURE: &str = include_str!("fixtures/genxsec_fxfx_negweights.log");
const GENXSEC_POWHEG_FIXTURE: &str = include_str!("fixtures/genxsec_powheg_unmatched.log");
const XSDB_FIXTURE: &str = include_str!("fixtures/xsdb_synthetic_defects.json");
const SUSY_1D_SPLIT_FIXTURE: &str = include_str!("fixtures/susy_wg_fuenf_1d_split.json");
const SUSY_2D_NOPARAMS_FIXTURE: &str = include_str!("fixtures/susy_wg_fuenf_2d_noparams.json");
const SUSY_HEPI_FIXTURE: &str = include_str!("fixtures/susy_wg_hepi.json");

fn eval_scalar_br(reg: &PackRegistry, id: &str) -> (f64, f64) {
    let (_, br) = reg.resolve_br(id).unwrap();
    let (val, unc) = br.evaluate(&BTreeMap::new()).unwrap();
    let rel = unc.total().unwrap();
    let abs_unc = val * rel.up.max(rel.down);
    (val, abs_unc)
}

fn eval_mh_br(reg: &PackRegistry, id: &str, m_h: f64) -> f64 {
    let (_, br) = reg.resolve_br(id).unwrap();
    let params = BTreeMap::from([("m_h".to_string(), m_h)]);
    let (val, _) = br.evaluate(&params).unwrap();
    val
}

// ============================================================================
// 1. PDG Branching-Ratio Closure & Classic LO 1/9 vs PDG 0.1086 Trap
// ============================================================================

#[test]
fn pdg_branching_ratio_closure_and_lo_one_ninth_ttbar_trap() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // (a) W boson closure: e nu + mu nu + tau nu + qq = 1.000 within combined uncertainty.
    let (w_e, du_we) = eval_scalar_br(&reg, "pdg-br:w_to_enu");
    let (w_mu, du_wmu) = eval_scalar_br(&reg, "pdg-br:w_to_munu");
    let (w_tau, du_wtau) = eval_scalar_br(&reg, "pdg-br:w_to_taunu");
    let (w_qq, du_wqq) = eval_scalar_br(&reg, "pdg-br:w_to_qq");
    let (w_lnu, du_wlnu) = eval_scalar_br(&reg, "pdg-br:w_to_lnu");
    let (w_lnu_1f, _) = eval_scalar_br(&reg, "pdg-br:w_to_lnu_1f");

    let w_sum_4 = w_e + w_mu + w_tau + w_qq;
    let w_unc_4 = libm::sqrt(du_we * du_we + du_wmu * du_wmu + du_wtau * du_wtau + du_wqq * du_wqq);
    assert!(
        (w_sum_4 - 1.0).abs() <= w_unc_4,
        "W exclusive BR sum {w_sum_4:.5} differs from 1.0 by more than combined unc {w_unc_4:.5}"
    );

    let w_sum_2 = w_lnu + w_qq;
    let w_unc_2 = libm::sqrt(du_wlnu * du_wlnu + du_wqq * du_wqq);
    assert!(
        (w_sum_2 - 1.0).abs() <= w_unc_2,
        "W (lnu + qq) sum {w_sum_2:.5} differs from 1.0 by more than combined unc {w_unc_2:.5}"
    );
    assert!((w_lnu - 3.0 * w_lnu_1f).abs() < 1e-12);

    // (b) Z boson closure: ee + mumu + tautau + nunu + qq = 1.000 within combined uncertainty.
    let (z_ee, du_zee) = eval_scalar_br(&reg, "pdg-br:z_to_ee");
    let (z_mumu, du_zmumu) = eval_scalar_br(&reg, "pdg-br:z_to_mumu");
    let (z_tautau, du_ztau) = eval_scalar_br(&reg, "pdg-br:z_to_tautau");
    let (z_nunu, du_znunu) = eval_scalar_br(&reg, "pdg-br:z_to_nunu");
    let (z_qq, du_zqq) = eval_scalar_br(&reg, "pdg-br:z_to_qq");
    let (z_ll, _) = eval_scalar_br(&reg, "pdg-br:z_to_ll");
    let (z_emu, _) = eval_scalar_br(&reg, "pdg-br:z_to_emu");

    let z_sum = z_ee + z_mumu + z_tautau + z_nunu + z_qq;
    let z_unc = libm::sqrt(
        du_zee * du_zee
            + du_zmumu * du_zmumu
            + du_ztau * du_ztau
            + du_znunu * du_znunu
            + du_zqq * du_zqq,
    );
    assert!(
        (z_sum - 1.0).abs() <= z_unc,
        "Z BR sum {z_sum:.6} differs from 1.0 by more than combined unc {z_unc:.6}"
    );
    assert!((z_ee + z_mumu - z_emu).abs() < 1e-12);
    assert!((z_ee + z_mumu + z_tautau - z_ll).abs() < 1e-12);

    // (c) Tau lepton closure: e nu nu + mu nu nu + had nu = 1.000 within combined uncertainty.
    let (tau_e, du_te) = eval_scalar_br(&reg, "pdg-br:tau_to_enunu");
    let (tau_mu, du_tmu) = eval_scalar_br(&reg, "pdg-br:tau_to_mununu");
    let (tau_had, du_thad) = eval_scalar_br(&reg, "pdg-br:tau_to_hadnu");
    let (tau_l, _) = eval_scalar_br(&reg, "pdg-br:tau_to_lnunu");

    let tau_sum = tau_e + tau_mu + tau_had;
    let tau_unc = libm::sqrt(du_te * du_te + du_tmu * du_tmu + du_thad * du_thad);
    assert!(
        (tau_sum - 1.0).abs() <= tau_unc,
        "tau BR sum {tau_sum:.5} differs from 1.0 by more than combined unc {tau_unc:.5}"
    );
    assert!((tau_e + tau_mu - tau_l).abs() < 1e-12);

    // (d) ttbar exclusive decay closure: dilepton + semileptonic + full-hadronic ~= 1.000.
    let br_tt_2l = w_lnu * w_lnu;
    let br_tt_lj = 2.0 * w_lnu * w_qq;
    let br_tt_fh = w_qq * w_qq;
    let tt_closure = br_tt_2l + br_tt_lj + br_tt_fh;
    assert!(
        (tt_closure - 1.0).abs() < 0.001,
        "ttbar decay channel closure failed: {tt_closure:.6}"
    );

    // (e) Classic +4.7% LO 1/9 vs PDG 0.1086 dilepton ttbar normalization trap!
    // Naive color counting gives BR_LO(W -> l nu) = 1/9 = 0.11111..., neglecting O(alpha_s/pi)
    // hadronic enhancement of W -> qq'. Squaring this 2.3% bias inflates dilepton ttbar by +4.7%.
    let lo_one_ninth = 1.0_f64 / 9.0_f64;
    let dilepton_bias = (lo_one_ninth * lo_one_ninth) / (w_lnu_1f * w_lnu_1f) - 1.0;
    assert!(
        (dilepton_bias - 0.0468).abs() < 0.001,
        "expected ~+4.7% LO 1/9 vs PDG 0.1086 dilepton bias, got {:.2}%",
        dilepton_bias * 100.0
    );
}

// ============================================================================
// 2. LHCHWG Self-Consistency (W+H + W-H = WH, Pauli 4e Interference, Smoothness, Required m_h)
// ============================================================================

#[test]
fn lhchwg_wh_charge_sum_and_correlated_scale_uncertainty() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // Check at BOTH 13.0 TeV (YR4) and 13.6 TeV (Interim-2024).
    let benchmarks = [
        ("yr4", 13.0, 125.00, 0.007, 0.005),
        ("yr4", 13.0, 125.09, 0.007, 0.005),
        ("interim-2024", 13.6, 125.00, 0.007, 0.004),
        ("interim-2024", 13.6, 125.09, 0.007, 0.004),
        ("interim-2024", 13.6, 125.38, 0.007, 0.004),
    ];

    for (ed, sqrt_s_tev, m_h, exp_scale_dn, exp_scale_up) in benchmarks {
        let e = SqrtSGeV::from_tev(sqrt_s_tev).unwrap();
        let params = BTreeMap::from([("m_h".to_string(), m_h)]);

        let wph = reg
            .lookup(&format!("lhc-higgs-wg@{ed}:wph"), e, &params)
            .unwrap();
        let wmh = reg
            .lookup(&format!("lhc-higgs-wg@{ed}:wmh"), e, &params)
            .unwrap();
        let wh = reg
            .lookup(&format!("lhc-higgs-wg@{ed}:wh"), e, &params)
            .unwrap();

        let (sum_xsec, sum_unc) = TheoryUnc::sum_processes(
            &[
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
            ],
            &BTreeSet::new(),
        )
        .unwrap();

        // Central sum W+H + W-H agrees with tabulated WH within 4-sig-fig table rounding (<0.1%).
        let rel_diff = (sum_xsec.pb() - wh.eval.xsec.pb()).abs() / wh.eval.xsec.pb();
        assert!(
            rel_diff < 1e-3,
            "W+H + W-H ({:.4} pb) disagrees with WH ({:.4} pb) at {sqrt_s_tev} TeV, m_H={m_h}",
            sum_xsec.pb(),
            wh.eval.xsec.pb()
        );

        // Shared WH scale correlation tag MUST add linearly, preserving exact relative scale unc!
        let scale = &sum_unc.components["scale"];
        let expected_corr = wh.eval.unc.components["scale"].correlation.as_deref();
        assert!(expected_corr.is_some());
        assert_eq!(scale.correlation.as_deref(), expected_corr);
        assert_eq!(scale.correlation.as_deref(), Some("higgs_wh_scale"));
        assert!((scale.down - exp_scale_dn).abs() < 1e-12);
        assert!((scale.up - exp_scale_up).abs() < 1e-12);

        // Total quadrature uncertainty matches WH total directly.
        let sum_tot = sum_unc.total().unwrap();
        let wh_tot = wh.eval.unc.total().unwrap();
        assert!((sum_tot.down - wh_tot.down).abs() < 1e-12);
        assert!((sum_tot.up - wh_tot.up).abs() < 1e-12);
    }
}

#[test]
fn lhchwg_four_fermion_pauli_interference_proves_explicit_br_tabulation_required() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let (z_ee, _) = eval_scalar_br(&reg, "pdg-br:z_to_ee");
    let (z_mumu, _) = eval_scalar_br(&reg, "pdg-br:z_to_mumu");

    // Verify across the benchmark Higgs masses in YR4: 120.0, 125.0, 125.09, 130.0 GeV.
    for m_h in [120.0, 125.0, 125.09, 130.0] {
        let br_zz = eval_mh_br(&reg, "lhc-higgs-wg:br_h_to_zz", m_h);
        let br_4e = eval_mh_br(&reg, "lhc-higgs-wg:br_h_to_4e", m_h);
        let br_2e2mu = eval_mh_br(&reg, "lhc-higgs-wg:br_h_to_2e2mu", m_h);
        let br_4l = eval_mh_br(&reg, "lhc-higgs-wg:br_h_to_4l", m_h);

        // Identical-fermion final state (4e): constructive Pauli interference enhances BR by ~+10%!
        let naive_4e = br_zz * z_ee * z_ee;
        let ratio_4e = br_4e / naive_4e;
        assert!(
            (1.07..=1.14).contains(&ratio_4e),
            "at m_H={m_h}, expected ~1.10x Pauli interference for H->4e, got {ratio_4e:.4}x"
        );

        // Distinct-flavor final state (2e2mu): no identical-fermion interference -> ~1.00x!
        let naive_2e2mu = 2.0 * br_zz * z_ee * z_mumu;
        let ratio_2e2mu = br_2e2mu / naive_2e2mu;
        assert!(
            (0.985..=1.015).contains(&ratio_2e2mu),
            "at m_H={m_h}, expected ~1.00x for H->2e2mu, got {ratio_2e2mu:.4}x"
        );

        // Channel sum consistency: BR(4e) + BR(4mu) + BR(2e2mu) == 2*BR(4e) + BR(2e2mu) ~= BR(4l).
        let sum_4l = 2.0 * br_4e + br_2e2mu;
        let rel_4l = (sum_4l - br_4l).abs() / br_4l;
        assert!(
            rel_4l < 1e-3,
            "at m_H={m_h}, 2*BR(4e)+BR(2e2mu)={sum_4l:.6e} disagrees with BR(4l)={br_4l:.6e}"
        );
    }
}

#[test]
fn lhchwg_yr4_grid_smoothness_monotonicity_node_recovery_and_strict_mh_enforcement() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();

    // Every major YR4 production mode decreases smoothly & monotonically across m_H in [120, 130] GeV.
    for slug in ["ggf", "vbf", "wph", "wmh", "zh", "tth"] {
        let id = format!("lhc-higgs-wg@yr4:{slug}");
        let (_, proc) = reg.resolve_process(&id, e13).unwrap();
        let ProcessGrid::Grid1D(grid) = &proc.grid else {
            panic!("{id} at 13 TeV must be a 1D m_h grid");
        };
        let nodes = grid.nodes_x();
        assert_eq!(nodes.len(), 38, "{id} YR4 grid should have 38 knots");
        assert_eq!(nodes[0], 120.0);
        assert_eq!(*nodes.last().unwrap(), 130.0);

        let mut prev_xsec = f64::INFINITY;
        for (idx, &mh) in nodes.iter().enumerate() {
            let params = BTreeMap::from([("m_h".to_string(), mh)]);
            let out = reg.lookup(&id, e13, &params).unwrap();
            assert!(out.eval.exact_node, "{id} at knot {mh} must be exact_node");
            let xs = out.eval.xsec.pb();
            assert!(
                xs <= prev_xsec,
                "{id} non-monotonic jump at m_H={mh}: {xs} > {prev_xsec}"
            );
            if idx > 0 {
                let rel_step = (prev_xsec - xs) / prev_xsec;
                assert!(
                    rel_step < 0.025,
                    "{id} unphysical discontinuity at m_H={mh}: drop {:.2}%",
                    rel_step * 100.0
                );
            }
            prev_xsec = xs;
        }

        // Strict overall decrease across the 10 GeV span.
        let xs_120 = reg
            .lookup(&id, e13, &BTreeMap::from([("m_h".into(), 120.0)]))
            .unwrap()
            .eval
            .xsec
            .pb();
        let xs_130 = reg
            .lookup(&id, e13, &BTreeMap::from([("m_h".into(), 130.0)]))
            .unwrap()
            .eval
            .xsec
            .pb();
        assert!(
            xs_120 > xs_130,
            "{id} must strictly decrease from 120 to 130 GeV"
        );
    }

    // Exact node recovery at 13.6 TeV Interim-2024 (pinned) and Report 5 (auto-resolved) knots.
    let ggf_13p6_interim = reg
        .lookup(
            "lhc-higgs-wg@interim-2024:ggf",
            e13p6,
            &BTreeMap::from([("m_h".into(), 125.09)]),
        )
        .unwrap();
    assert!(ggf_13p6_interim.eval.exact_node);
    assert_eq!(
        ggf_13p6_interim.eval.xsec.pb().to_bits(),
        52.17_f64.to_bits()
    );

    let ggf_13p6_r5 = reg
        .lookup(
            "lhc-higgs-wg:ggf",
            e13p6,
            &BTreeMap::from([("m_h".into(), 125.09)]),
        )
        .unwrap();
    assert_eq!(ggf_13p6_r5.pack.edition, "r5-2026");
    assert!(ggf_13p6_r5.eval.exact_node);
    assert_eq!(ggf_13p6_r5.eval.xsec.pb().to_bits(), 51.60_f64.to_bits());

    // Strict m_h required enforcement on BOTH Higgs cross sections AND Higgs BRs (zero silent defaults!).
    for (id, e) in [
        ("lhc-higgs-wg:ggf", e13),
        ("lhc-higgs-wg:ggf", e13p6),
        ("lhc-higgs-wg:vbf", e13p6),
        ("lhc-higgs-wg:tth", e13),
    ] {
        let err = reg.lookup(id, e, &BTreeMap::new()).unwrap_err();
        assert!(
            matches!(err, XsecError::MissingParameter { ref param, .. } if param == "m_h"),
            "{id} at {} TeV must reject missing m_h (got {err:?})",
            e.tev()
        );
    }

    for br_id in [
        "lhc-higgs-wg:br_h_to_bb",
        "lhc-higgs-wg:br_h_to_gamgam",
        "lhc-higgs-wg:br_h_to_4e",
        "lhc-higgs-wg:br_h_to_4l",
    ] {
        let (_, br) = reg.resolve_br(br_id).unwrap();
        let err = br.evaluate(&BTreeMap::new()).unwrap_err();
        assert!(
            matches!(err, XsecError::MissingParameter { ref param, .. } if param == "m_h"),
            "Higgs BR {br_id} must reject missing m_h (got {err:?})"
        );
    }
}

// ============================================================================
// 3. Interpolation, N-D Grids & SUSY-WG Importer Parity
// ============================================================================

#[test]
fn leave_every_other_node_out_pchip_accuracy_on_colored_and_ewkino_susy_curves() {
    // Representative 13 TeV SUSY colored (gluino-pair NNLO+NNLL) & EWKino (higgsino NLO+NLL) curves.
    let curves: &[(&str, &[f64], &[f64])] = &[
        (
            "gluino_pair_nnlo_nnll",
            &[
                1000.0, 1100.0, 1200.0, 1300.0, 1400.0, 1500.0, 1600.0, 1700.0, 1800.0, 1900.0,
                2000.0,
            ],
            &[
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
            ],
        ),
        (
            "ewkino_wino_nlo_nll",
            &[
                200.0, 250.0, 300.0, 350.0, 400.0, 450.0, 500.0, 550.0, 600.0, 650.0, 700.0,
            ],
            &[
                1.807, 0.7824, 0.3869, 0.2085, 0.1210, 0.07368, 0.04635, 0.03018, 0.02014, 0.01368,
                0.009450,
            ],
        ),
    ];

    for &(label, masses, sigmas) in curves {
        let mut coarse_m = Vec::new();
        let mut coarse_d = Vec::new();
        for i in (0..masses.len()).step_by(2) {
            coarse_m.push(masses[i]);
            coarse_d.push(GridDatum {
                xsec: CrossSection::from_pb(sigmas[i]).unwrap(),
                unc: TheoryUnc::new(
                    TotalRule::Given,
                    Some(AsymRel::symmetric(0.08).unwrap()),
                    BTreeMap::new(),
                )
                .unwrap(),
            });
        }

        let axis = AxisSpec {
            name: "m_susy".into(),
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

        for i in (1..masses.len()).step_by(2) {
            let res_p = pchip.eval(label, masses[i]).unwrap();
            let res_l = linear.eval(label, masses[i]).unwrap();
            let true_xs = sigmas[i];
            let abs_err_p = (res_p.xsec.pb() - true_xs).abs();
            let rel_err_p = abs_err_p / true_xs;
            let rel_err_l = (res_l.xsec.pb() - true_xs).abs() / true_xs;

            assert!(
                rel_err_p < 0.01,
                "{label} PCHIP error at {} GeV exceeded 1%: {:.4}%",
                masses[i],
                rel_err_p * 100.0
            );
            assert!(
                rel_err_p <= rel_err_l,
                "{label} PCHIP ({rel_err_p:.5}) must match or beat linear ({rel_err_l:.5}) at {} GeV",
                masses[i]
            );
            let est = res_p
                .interp_err_pb
                .expect("off-node PCHIP must report |pchip - linear| estimate");
            assert!(
                abs_err_p <= est,
                "{label} at {} GeV: true PCHIP error {abs_err_p:.4e} exceeded |pchip - linear| bound {est:.4e}",
                masses[i]
            );
        }

        // Strict OutOfBounds refusal below min and above max knot.
        assert!(matches!(
            pchip.eval(label, masses[0] * 0.9),
            Err(XsecError::OutOfBounds { .. })
        ));
        assert!(matches!(
            pchip.eval(label, *masses.last().unwrap() * 1.1),
            Err(XsecError::OutOfBounds { .. })
        ));
    }
}

#[test]
fn grid_exact_node_bit_identity_and_nd_missing_corner_out_of_support() {
    let xs = vec![200.0, 400.0, 600.0, 800.0];
    let ys = [1.807, 0.1210, 0.02014, 0.00476];
    let data: Vec<GridDatum> = ys
        .iter()
        .map(|&s| GridDatum {
            xsec: CrossSection::from_pb(s).unwrap(),
            unc: TheoryUnc::zero(),
        })
        .collect();
    let axis = AxisSpec {
        name: "m".into(),
        unit: Some("GeV".into()),
        scale: AxisScale::Log,
    };

    for mode in [
        InterpMethod::Pchip,
        InterpMethod::Linear,
        InterpMethod::None,
    ] {
        let g = Grid1D::new(axis.clone(), mode, xs.clone(), data.clone()).unwrap();
        for (&x, &y) in xs.iter().zip(ys.iter()) {
            let res = g.eval("bit_id", x).unwrap();
            assert!(res.exact_node);
            assert_eq!(res.xsec.pb().to_bits(), y.to_bits());
        }
    }

    // 2D rectilinear grid with one missing corner (triangular upper-half):
    // exact corners succeed bit-for-bit, while interior off-node query fails with OutOfSupport!
    let axes = vec![
        AxisSpec {
            name: "m_gl".into(),
            unit: Some("GeV".into()),
            scale: AxisScale::Log,
        },
        AxisSpec {
            name: "m_sq".into(),
            unit: Some("GeV".into()),
            scale: AxisScale::Log,
        },
    ];
    let mk = |s: f64| GridDatum {
        xsec: CrossSection::from_pb(s).unwrap(),
        unc: TheoryUnc::zero(),
    };
    let tri_pts = vec![
        (vec![1000.0, 1000.0], mk(0.420)),
        (vec![1000.0, 1200.0], mk(0.215)),
        (vec![1200.0, 1200.0], mk(0.098)),
    ];
    let grid =
        RectilinearGrid::try_from_points("tri_2d", axes, InterpMethod::Linear, &tri_pts).unwrap();
    assert!(!grid.is_complete_tensor());

    // Exact populated corners recover bit-for-bit.
    for (coords, datum) in &tri_pts {
        let p = BTreeMap::from([("m_gl".into(), coords[0]), ("m_sq".into(), coords[1])]);
        let res = grid.eval("tri_2d", &p).unwrap();
        assert!(res.exact_node);
        assert_eq!(res.xsec.pb().to_bits(), datum.xsec.pb().to_bits());
    }

    // Querying the missing corner OR the interior of the incomplete cell MUST fail with OutOfSupport!
    let missing_corner = BTreeMap::from([("m_gl".into(), 1200.0), ("m_sq".into(), 1000.0)]);
    assert!(matches!(
        grid.eval("tri_2d", &missing_corner),
        Err(XsecError::OutOfSupport { .. })
    ));
    let interior = BTreeMap::from([("m_gl".into(), 1100.0), ("m_sq".into(), 1100.0)]);
    assert!(matches!(
        grid.eval("tri_2d", &interior),
        Err(XsecError::OutOfSupport { .. })
    ));
}

#[test]
fn susy_wg_importer_handles_all_three_schemas_missing_params_110p0_and_hepi() {
    // (a) Schema 3 (split scale + pdf, >16 points -> companion CSV, '110p0' keys, list process_id).
    let out_split = import_susy_wg_json(
        SUSY_1D_SPLIT_FIXTURE,
        "susy-split",
        "2026.01",
        13.0,
        SusyWgFormat::Auto,
    )
    .unwrap();
    assert_eq!(out_split.process_count, 1);
    assert!(!out_split.tables.is_empty());
    let pack_split = Pack::from_toml_str(&out_split.pack_toml, |name| {
        out_split.tables.get(name).map(String::as_str)
    })
    .unwrap();
    let eval_110 = pack_split.processes[0]
        .evaluate(&BTreeMap::from([("m_hino".into(), 110.0)]))
        .unwrap();
    assert!(eval_110.exact_node);
    assert_eq!(eval_110.xsec.pb().to_bits(), 8.95_f64.to_bits());
    assert!(eval_110.unc.components.contains_key("scale"));
    assert!(eval_110.unc.components.contains_key("pdf"));
    // Negative unc_scale_down_pb (-0.32) normalized to positive relative magnitude 0.32 / 8.95!
    assert!((eval_110.unc.components["scale"].down - (0.32 / 8.95)).abs() < 1e-12);

    // (b) Schema 2 (asymmetric total unc_up_pb / negative unc_down_pb) + missing `parameters`
    //     inferred from 2D nested dict depth -> triangular grid sets interp = "none".
    let out_2d = import_susy_wg_json(
        SUSY_2D_NOPARAMS_FIXTURE,
        "susy-tri",
        "2026.01",
        13.0,
        SusyWgFormat::Auto,
    )
    .unwrap();
    let pack_2d = Pack::from_toml_str(&out_2d.pack_toml, |name| {
        out_2d.tables.get(name).map(String::as_str)
    })
    .unwrap();
    assert_eq!(pack_2d.processes[0].axis_names(), vec!["m1", "m2"]);
    let eval_2d = pack_2d.processes[0]
        .evaluate(&BTreeMap::from([
            ("m1".into(), 1000.0),
            ("m2".into(), 1200.0),
        ]))
        .unwrap();
    assert_eq!(eval_2d.xsec.pb().to_bits(), 0.215_f64.to_bits());
    let tot_2d = eval_2d.unc.total().unwrap();
    assert!((tot_2d.down - (0.031 / 0.215)).abs() < 1e-12);
    assert!((tot_2d.up - (0.026 / 0.215)).abs() < 1e-12);

    // (c) Schema 1 (symmetric `unc_pb`) inline JSON check.
    let sym_json = r#"{
      "process_id": "synth_stop_sym",
      "order": "NNLO+NNLL",
      "parameters": ["m_stop"],
      "data": {
        "500p0": { "xsec_pb": 0.609, "unc_pb": 0.045 },
        "600p0": { "xsec_pb": 0.205, "unc_pb": 0.017 },
        "700p0": { "xsec_pb": 0.0783, "unc_pb": 0.0072 }
      }
    }"#;
    let out_sym = import_susy_wg_json(
        sym_json,
        "susy-sym",
        "2026.01",
        13.0,
        SusyWgFormat::Fuenfundachtzig,
    )
    .unwrap();
    let pack_sym = Pack::from_toml_str(&out_sym.pack_toml, |name| {
        out_sym.tables.get(name).map(String::as_str)
    })
    .unwrap();
    let eval_sym = pack_sym.processes[0]
        .evaluate(&BTreeMap::from([("m_stop".into(), 600.0)]))
        .unwrap();
    assert_eq!(eval_sym.xsec.pb().to_bits(), 0.205_f64.to_bits());
    let tot_sym = eval_sym.unc.total().unwrap();
    assert!((tot_sym.down - (0.017 / 0.205)).abs() < 1e-12);
    assert!((tot_sym.up - (0.017 / 0.205)).abs() < 1e-12);

    // (d) HEPi multi-order JSON layout round-tripping cleanly through Pack::from_toml_str.
    let out_hepi = import_susy_wg_json(
        SUSY_HEPI_FIXTURE,
        "susy-hepi",
        "2026.01",
        13.0,
        SusyWgFormat::Auto,
    )
    .unwrap();
    assert_eq!(out_hepi.process_count, 2);
    let pack_hepi = Pack::from_toml_str(&out_hepi.pack_toml, |name| {
        out_hepi.tables.get(name).map(String::as_str)
    })
    .unwrap();
    assert_eq!(pack_hepi.processes.len(), 2);
    let mut reg = PackRegistry::new();
    reg.mount(pack_hepi).unwrap();
    let nlo = reg
        .lookup(
            "susy-hepi:synth_slepton_pair_nlo_nll",
            SqrtSGeV::from_tev(13.0).unwrap(),
            &BTreeMap::from([("m_slep".into(), 200.0)]),
        )
        .unwrap();
    assert_eq!(nlo.eval.xsec.pb().to_bits(), 0.0162_f64.to_bits());
}

// ============================================================================
// 4. Three-Format Pipeline Invariant: ATLAS PMG, CMS GenXSecAnalyzer, CMS XSDB
// ============================================================================

#[test]
fn three_format_pipeline_roundtrip_atlas_pmg_cms_genxsec_and_xsdb() {
    // --- (a) ATLAS PMG (4 campaigns, composite (DSID, e-tag), 7-digit DSIDs) ---
    let db = PmgDatabase::parse_str(PMG_FIXTURE).unwrap();
    assert_eq!(db.len(), 9);
    assert_eq!(db.by_dsid(410470).len(), 2);
    assert_eq!(db.by_dsid(9000123).len(), 2);

    let pmg_toml = db
        .to_pack_toml("atlas-pmg-audit", "mc23", 13.6, "ATLAS:PMGxsecDB")
        .unwrap();
    let pmg_pack = Pack::from_toml_str(&pmg_toml, |_| None).unwrap();
    assert_eq!(pmg_pack.processes.len(), 9);

    let mut pmg_reg = PackRegistry::new();
    pmg_reg.mount(pmg_pack).unwrap();
    // ATLAS PMG packs store effective sample cross sections (`crossSection * kFactor * genFiltEff`)
    // with `includes = ["filter_eff", "k_factor"]`, matching `PMGTools::getAMIXsection * k * eps`.
    let pmg_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ttbar_410470_e6337"
process = "atlas-pmg-audit:dsid_410470_e6337"
generator = { xsec_pb = 452.33, source = "ATLAS:PMG", matching = "none" }

[[sample]]
name = "ttbar_410470_e8514"
process = "atlas-pmg-audit:dsid_410470_e8514"
generator = { xsec_pb = 452.33, source = "ATLAS:PMG", matching = "none" }

[[sample]]
name = "diboson_9000123_e9001"
process = "atlas-pmg-audit:dsid_9000123_e9001"
generator = { xsec_pb = 4.051, source = "ATLAS:PMG", matching = "ckkw" }
"#,
    )
    .unwrap();
    let pmg_lock = build_lock(&pmg_manifest, &pmg_reg, LockOptions::default()).unwrap();
    assert_eq!(pmg_lock.lint_report.denied_count(), 0);
    assert!(
        (pmg_lock.lock.payload.samples["ttbar_410470_e6337"]
            .xsec_pb
            .unwrap()
            - (729.77 * 0.54382 * 1.139756))
            .abs()
            < 1e-9
    );
    assert!(
        (pmg_lock.lock.payload.samples["ttbar_410470_e8514"]
            .xsec_pb
            .unwrap()
            - (831.76 * 0.54382 * 1.000000))
            .abs()
            < 1e-9
    );
    assert!(
        (pmg_lock.lock.payload.samples["diboson_9000123_e9001"]
            .xsec_pb
            .unwrap()
            - (12.345 * 0.3125 * 1.0500))
            .abs()
            < 1e-9
    );

    // Re-applying filter_eff on top of an imported PMG effective cross section MUST trigger XS003!
    let pmg_double = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ttbar_410470_double_filt"
process = "atlas-pmg-audit:dsid_410470_e6337"
filter_eff = 0.54382
generator = { xsec_pb = 452.33, source = "ATLAS:PMG", matching = "none" }
"#,
    )
    .unwrap();
    let pmg_double_res = build_lock(&pmg_double, &pmg_reg, LockOptions::default()).unwrap();
    assert!(pmg_double_res
        .lint_report
        .has_rule(hep_xsec::LintRule::DoubleCountedFactor));
    assert_eq!(pmg_double_res.lint_report.denied_count(), 1);

    // --- (b) CMS GenXSecAnalyzer (weighted filter eff ONLY; never unweighted!) ---
    let rep_fxfx = GenXSecReport::parse_str(GENXSEC_FXFX_FIXTURE).unwrap();
    assert!((rep_fxfx.filter_eff_weighted.unwrap() - 0.32).abs() < 1e-12);
    assert!((rep_fxfx.filter_eff_unweighted.unwrap() - 0.48).abs() < 1e-12);
    // Final cross section must equal after_matching * filter_eff_weighted (NOT unweighted!).
    assert!(
        (rep_fxfx.after_matching_pb.unwrap() * rep_fxfx.filter_eff_weighted.unwrap()
            - rep_fxfx.after_filter_pb.unwrap())
        .abs()
            < 1e-6
    );
    // If weighted filter_eff == 1.0 while unweighted == 0.48, FilterEff tag MUST NOT be added.
    let mut unity_weighted = rep_fxfx.clone();
    unity_weighted.filter_eff_weighted = Some(1.0);
    let gw_unity = unity_weighted
        .to_generator_witness(MatchingScheme::Fxfx, false)
        .unwrap();
    assert!(!gw_unity
        .includes
        .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));

    // Full pipeline round-trip: GenXSecReport -> xsec-pack/0 -> Pack::from_toml_str -> build_lock.
    let gx_toml = rep_fxfx
        .to_pack_toml(
            "cms-genxsec-audit",
            "2026.01",
            "dy_fxfx_filtered",
            13.6,
            MatchingScheme::Fxfx,
        )
        .unwrap();
    let gx_pack = Pack::from_toml_str(&gx_toml, |_| None).unwrap();
    let mut gx_reg = PackRegistry::new();
    gx_reg.mount(gx_pack).unwrap();
    let gx_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "DY_FxFx"
process = "cms-genxsec-audit:dy_fxfx_filtered"
generator = { xsec_pb = 673.6, source = "GenXSecAnalyzer", matching = "fxfx", includes = ["matching", "filter_eff"] }
"#,
    )
    .unwrap();
    let gx_lock = build_lock(&gx_manifest, &gx_reg, LockOptions::default()).unwrap();
    assert_eq!(gx_lock.lint_report.denied_count(), 0);
    assert!((gx_lock.lock.payload.samples["DY_FxFx"].xsec_pb.unwrap() - 673.6).abs() < 1e-9);

    // Unmatched POWHEG log passes cleanly even at LHE stage.
    let rep_powheg = GenXSecReport::parse_str(GENXSEC_POWHEG_FIXTURE).unwrap();
    let gw_powheg = rep_powheg
        .to_generator_witness(MatchingScheme::None, true)
        .unwrap();
    assert!(gw_powheg.lhe_level && gw_powheg.matching == MatchingScheme::None);

    // --- (c) CMS XSDB ("0.0" quarantine, "2%" vs abs pb, campaign guard, loud duplicate tie) ---
    let xsdb = parse_xsdb_json(XSDB_FIXTURE).unwrap();
    assert_eq!(xsdb.records.len(), 6);
    assert_eq!(xsdb.quarantined.len(), 4);
    assert!(xsdb.records.iter().all(|r| r.cross_section_pb > 0.0));

    // "2%" and absolute "1.95" pb on 97.50 pb both normalize to exact 0.02 relative uncertainty.
    let r22 = xsdb
        .resolve_unique("SynthTTto2L2Nu_13p6TeV", Some("Summer22"))
        .unwrap();
    let r22ee = xsdb
        .resolve_unique("SynthTTto2L2Nu_13p6TeV", Some("Summer22EE"))
        .unwrap();
    assert!((r22.total_uncertainty_rel.unwrap() - 0.02).abs() < 1e-12);
    assert!((r22ee.total_uncertainty_rel.unwrap() - 0.02).abs() < 1e-12);
    assert!(campaign_matches("Run3Summer22", "Summer22"));
    assert!(!campaign_matches("Run3Summer22EE", "Summer22"));

    // Duplicate without campaign MUST fail loudly (never silently pick first/last).
    assert!(matches!(
        xsdb.resolve_unique("SynthTTto2L2Nu_13p6TeV", None),
        Err(XsecError::AmbiguousMatch { .. })
    ));
    let tie_json = r#"[
      {"process_name": "TieProc", "campaign": "Summer22EE", "cross_section": "10.0"},
      {"process_name": "TieProc", "campaign": "Summer22EE", "cross_section": "11.0"}
    ]"#;
    let tie_rep = parse_xsdb_json(tie_json).unwrap();
    assert!(matches!(
        tie_rep.to_pack_toml("xsdb-tie", "2026.01", 13.6),
        Err(XsecError::AmbiguousMatch { .. })
    ));

    // Full pipeline round-trip: XSDB -> xsec-pack/0 -> Pack::from_toml_str -> build_lock.
    let xsdb_toml = xsdb
        .to_pack_toml("cms-xsdb-audit", "2026.01", 13.6)
        .unwrap();
    let xsdb_pack = Pack::from_toml_str(&xsdb_toml, |_| None).unwrap();
    assert_eq!(xsdb_pack.processes.len(), 6);
    let mut xsdb_reg = PackRegistry::new();
    xsdb_reg.mount(xsdb_pack).unwrap();
    let xsdb_manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_S22EE"
process = "cms-xsdb-audit:synthttto2l2nu_13p6tev_run3summer22ee"
generator = { xsec_pb = 97.50, source = "CMS XSDB", matching = "none" }
"#,
    )
    .unwrap();
    let xsdb_lock = build_lock(&xsdb_manifest, &xsdb_reg, LockOptions::default()).unwrap();
    assert_eq!(xsdb_lock.lint_report.denied_count(), 0);
    assert!((xsdb_lock.lock.payload.samples["TT_S22EE"].xsec_pb.unwrap() - 97.50).abs() < 1e-12);
}
