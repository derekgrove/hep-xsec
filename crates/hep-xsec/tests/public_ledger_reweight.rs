#![cfg(feature = "bundled-packs")]
//! # Public Normalization Ledger & Safe Reweighting Verification Suite (v0.2.0)
//!
//! Independently verifies every physics, numerical, cryptographic, and safety invariant of
//! `xsec-ledger/0` ([`NormLedger`], [`build_ledger`]) and `xsec-reweight/0` ([`plan_reweight`],
//! [`plan_ledger_reweight`], [`ReweightPlan`]):
//!
//! 1. **Exact yield closure & multi-era determinism:** `sum_s Y_s == total_expected_yield`,
//!    `w_lumi * sumW == expected_yield == xsec_pb * lumi_inv_pb` to `< 1e-12` rel across exact
//!    and off-node Run 3 samples (`Summer22` + `Summer22EE`), manifest-order invariance under
//!    `serde_json/preserve_order`, and cryptographic tamper detection on `payload`.
//! 2. **Negative-weight bookkeeping guards (`XS020` / `XS021`) & signed interference:** catches
//!    the classic `sum_gen_weights == n_events_raw` bug, verifies explicit suppression auditing,
//!    hard-rejects invalid `sum_gen_weights`, non-finite values, `f_neg > 1.0`, and Cauchy-Schwarz
//!    violations (`n_eff > n_events_raw`), and validates both `SignedNormPolicy::AlgebraicSigned`
//!    and `SignedNormPolicy::AbsoluteMagnitude` with self-verifying derivations.
//! 3. **Correlated systematic yield propagation:** proves `correlated_yield_shifts[tag]` matches
//!    direct simultaneous `+1 sigma` / `-1 sigma` ledger re-evaluation to `< 1e-12` rel, proves
//!    `total_correlated_yield_shift` matches direct quadrature across independent nuisance groups,
//!    and preserves single-sample `TotalRule::Linear` semantics (e.g. di-Higgs `HH`).
//! 4. **Cryptographic `lock_sha256` pinning & tamper guard:** verifies `XsecError::LedgerLockMismatch`
//!    against any modified lockfile and `XsecError::InvalidLock` against tampered lock digests.
//! 5. **End-to-end `explain_sample` / `explain_yield` provenance:** traces `LumiWeight` and
//!    expected yields through `sigma_eff * L / sumW` back to primary-paper `source`, `locator`,
//!    and `printed` values with exact `recompute_value()` and bare-special-free LaTeX.
//! 6. **Safe reweighting & exhaustive `must_reskim` hard blocks:** proves `r_s * old == new` to
//!    `< 1e-12` rel with `Derivation::Product` for safe updates, and hard-blocks EVERY unsafe
//!    transition with `must_reskim = true`, `scale_factor = None`, and `XsecError::ReweightBlocked`.

use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::export::export_correctionlib_reweight;
use hep_xsec::{
    build_ledger, build_ledger_checked, build_lock, bundled_registry, plan_ledger_reweight,
    plan_ledger_reweight_with_options, plan_reweight, plan_reweight_with_options, AnalysisManifest,
    Derivation, ExplainReport, LedgerManifest, LedgerOptions, LintLevel, LintRule, LockFile,
    LockOptions, LumiWeight, NormLedger, Pack, ReskimReason, ReweightKind, ReweightOptions,
    ReweightPlan, ReweightStatus, SignedNormPolicy, SqrtSGeV, XsecError,
};

fn assert_rel_close(label: &str, actual: f64, expected: f64, rel_tol: f64) {
    let denom = actual.abs().max(expected.abs()).max(1e-30);
    let rel_diff = (actual - expected).abs() / denom;
    assert!(
        rel_diff <= rel_tol,
        "{label}: actual={actual:.16e} disagrees with expected={expected:.16e} (rel_diff={rel_diff:.3e} > {rel_tol:.3e})"
    );
}

fn assert_recomputes_exact(label: &str, report: &ExplainReport) {
    let recomputed = report
        .derivation
        .recompute_value()
        .unwrap_or_else(|e| panic!("{label}: derivation.recompute_value() failed: {e}"));
    assert_rel_close(
        &format!("{label} recompute vs report.value"),
        recomputed,
        report.value,
        1e-12,
    );
    assert_rel_close(
        &format!("{label} check_recomputed"),
        report.check_recomputed,
        recomputed,
        1e-12,
    );
    assert!(report.check_exact, "{label}: expected check_exact = true");
}

fn assert_latex_clean(label: &str, tex: &str) {
    assert!(
        tex.contains("\\begin{align*}") && tex.contains("\\end{align*}"),
        "{label}: missing align* environment:\n{tex}"
    );
    let mut depth = 0i32;
    for line in tex.lines() {
        if line.trim_start().starts_with('%') {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '\\' {
                i += 2;
                continue;
            }
            match chars[i] {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    assert!(depth >= 0, "{label}: unbalanced '}}' in line: {line}");
                }
                _ => {}
            }
            i += 1;
        }
    }
    assert_eq!(depth, 0, "{label}: unclosed '{{' in LaTeX:\n{tex}");

    if let (Some(tab_start), Some(tab_end)) =
        (tex.find("\\begin{tabular}"), tex.find("\\end{tabular}"))
    {
        let tabular = &tex[tab_start..tab_end];
        for line in tabular.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("\\toprule")
                || trimmed.starts_with("\\midrule")
                || trimmed.starts_with("\\bottomrule")
            {
                continue;
            }
            let chars: Vec<char> = trimmed.chars().collect();
            let mut i = 0;
            let mut in_math = false;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == '$' {
                    in_math = !in_math;
                    i += 1;
                    continue;
                }
                if !in_math && matches!(chars[i], '_' | '^' | '%' | '#') {
                    panic!(
                        "{label}: bare unescaped '{}' in tabular text row:\n  {trimmed}",
                        chars[i]
                    );
                }
                i += 1;
            }
            assert!(!in_math, "{label}: unclosed '$' in tabular row: {trimmed}");
        }
    }

    let align_start = tex.find("\\begin{align*}").unwrap();
    let align_end = tex.find("\\end{align*}").unwrap();
    let align = &tex[align_start..align_end];
    for macro_prefix in ["\\mathrm{", "\\text{"] {
        let mut rest = align;
        while let Some(pos) = rest.find(macro_prefix) {
            let after = &rest[pos + macro_prefix.len()..];
            let chars: Vec<char> = after.chars().collect();
            let mut i = 0;
            let mut brace = 1i32;
            while i < chars.len() && brace > 0 {
                if chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                match chars[i] {
                    '{' => brace += 1,
                    '}' => brace -= 1,
                    '_' | '^' => {
                        panic!(
                            "{label}: bare '{}' inside {macro_prefix}...}} in align*:\n{align}",
                            chars[i]
                        );
                    }
                    _ => {}
                }
                i += 1;
            }
            rest = &after[1..];
        }
    }
}

fn build_run3_multi_era_lock() -> (hep_xsec::PackRegistry, LockFile) {
    let reg = bundled_registry().unwrap();
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggF_22"
campaign = "Summer22"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.1, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "VBF_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.09 }
generator = { xsec_pb = 4.07, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggF_offnode_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }
generator = { xsec_pb = 52.05, source = "GenXSecAnalyzer", matching = "none" }
"#,
    )
    .unwrap();
    let res = build_lock(&manifest, &reg, LockOptions::new()).unwrap();
    assert_eq!(res.lint_report.denied_count(), 0);
    (reg, res.lock)
}

#[test]
fn multi_era_run3_ledger_exact_yield_closure_order_invariance_and_tamper_guard() {
    let (reg, lock) = build_run3_multi_era_lock();

    // Confirm off-node sample really is deferred in the lockfile.
    assert!(!lock.payload.samples["ggF_offnode_22EE"].exact_node);
    assert!(lock.payload.samples["ggF_offnode_22EE"].xsec_pb.is_none());

    let toml_fwd = format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"

[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"

[eras.Summer22EE]
lumi = 26671.7
unit = "inv_pb"

[[sample]]
name = "TT_22"
sum_gen_weights = 24800000.0
n_events_raw = 35000000
f_neg = 0.145
n_eff = 19500000.0

[[sample]]
name = "TT_22EE"
sum_gen_weights = 81200000.0
n_events_raw = 115000000
f_neg = 0.147
n_eff = 64000000.0

[[sample]]
name = "ggF_22"
sum_gen_weights = 1250000.0
n_events_raw = 2000000
f_neg = 0.1875

[[sample]]
name = "VBF_22EE"
era = "Summer22EE"
sum_gen_weights = 980000.0
n_events_raw = 1000000
n_eff = 960000.0

[[sample]]
name = "ggF_offnode_22EE"
sum_gen_weights = 3100000.0
n_events_raw = 5000000
f_neg = 0.19
"#,
        lock.lock_sha256
    );

    // Reversed [eras] and [[sample]] declaration order must produce bit-identical canonical JSON and SHA-256.
    let toml_rev = format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"

[eras.Summer22EE]
lumi = 26671.7
unit = "inv_pb"

[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"

[[sample]]
name = "ggF_offnode_22EE"
sum_gen_weights = 3100000.0
n_events_raw = 5000000
f_neg = 0.19

[[sample]]
name = "VBF_22EE"
era = "Summer22EE"
sum_gen_weights = 980000.0
n_events_raw = 1000000
n_eff = 960000.0

[[sample]]
name = "ggF_22"
sum_gen_weights = 1250000.0
n_events_raw = 2000000
f_neg = 0.1875

[[sample]]
name = "TT_22EE"
sum_gen_weights = 81200000.0
n_events_raw = 115000000
f_neg = 0.147
n_eff = 64000000.0

[[sample]]
name = "TT_22"
sum_gen_weights = 24800000.0
n_events_raw = 35000000
f_neg = 0.145
n_eff = 19500000.0
"#,
        lock.lock_sha256
    );

    let m_fwd = LedgerManifest::from_toml_str(&toml_fwd).unwrap();
    let m_rev = LedgerManifest::from_toml_str(&toml_rev).unwrap();

    // Deferred off-node sample requires a PackRegistry.
    let err_no_reg = build_ledger(&m_fwd, &lock, None, LedgerOptions::new()).unwrap_err();
    assert!(
        matches!(err_no_reg, XsecError::InvalidLedger(_)),
        "expected InvalidLedger when registry omitted for off-node sample, got {err_no_reg:?}"
    );

    let res_fwd = build_ledger(&m_fwd, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    let res_rev = build_ledger(&m_rev, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert_eq!(res_fwd.lint_report.denied_count(), 0);
    assert_eq!(res_rev.lint_report.denied_count(), 0);

    // Sample-order & era-order invariance (also verified under serde_json/preserve_order).
    assert_eq!(res_fwd.ledger.ledger_sha256, res_rev.ledger.ledger_sha256);
    let canon_fwd = res_fwd.ledger.to_canonical_json().unwrap();
    let canon_rev = res_rev.ledger.to_canonical_json().unwrap();
    assert_eq!(canon_fwd, canon_rev);

    let ledger = &res_fwd.ledger;
    assert_eq!(ledger.payload.samples.len(), 5);
    assert_rel_close(
        "Summer22 lumi inv_pb",
        ledger.payload.eras_inv_pb["Summer22"],
        7980.4,
        1e-12,
    );
    assert_rel_close(
        "Summer22EE lumi inv_pb",
        ledger.payload.eras_inv_pb["Summer22EE"],
        26671.7,
        1e-12,
    );

    // Verify off-node cross section matches direct registry lookup.
    let direct_offnode = reg
        .lookup(
            "lhc-higgs-wg@interim-2024:ggf",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &BTreeMap::from([("m_h".to_string(), 125.25)]),
        )
        .unwrap();
    assert_rel_close(
        "off-node ggF xsec_pb",
        ledger.payload.samples["ggF_offnode_22EE"].xsec_pb,
        direct_offnode.eval.xsec.pb(),
        1e-12,
    );

    // Exact per-sample and total yield closure to < 1e-12 rel.
    let mut sum_y = 0.0_f64;
    for (name, s) in &ledger.payload.samples {
        let from_weight = s.lumi_weight.weight() * s.sum_gen_weights;
        let from_method = s.lumi_weight.expected_yield(s.sum_gen_weights).unwrap();
        let from_xsec = s.xsec_pb * s.lumi_inv_pb;
        assert_rel_close(
            &format!("{name}: w * sumW == Y"),
            from_weight,
            s.expected_yield,
            1e-12,
        );
        assert_rel_close(
            &format!("{name}: expected_yield() == Y"),
            from_method,
            s.expected_yield,
            1e-12,
        );
        assert_rel_close(
            &format!("{name}: sigma * L == Y"),
            from_xsec,
            s.expected_yield,
            1e-12,
        );
        sum_y += s.expected_yield;
    }
    assert_rel_close(
        "sum_s Y_s == total_expected_yield",
        sum_y,
        ledger.payload.total_expected_yield,
        1e-12,
    );

    // Canonical JSON round-trip & byte-level payload tamper detection.
    let reloaded = NormLedger::from_json_str(&canon_fwd).unwrap();
    assert_eq!(reloaded, *ledger);
    reloaded.verify_against_lock(&lock).unwrap();

    for (needle, replacement) in [
        ("26671.7", "26671.8"),
        ("81200000.0", "81200001.0"),
        ("\"Summer22EE\"", "\"Summer22EF\""),
    ] {
        assert!(
            canon_fwd.contains(needle),
            "expected canonical JSON to contain '{needle}'"
        );
        let tampered = canon_fwd.replacen(needle, replacement, 1);
        let err = NormLedger::from_json_str(&tampered).unwrap_err();
        assert!(
            matches!(err, XsecError::InvalidLedger(_)),
            "tampering '{needle}' -> '{replacement}' must fail with InvalidLedger, got {err:?}"
        );
    }
}

#[test]
fn negative_weight_trap_xs020_xs021_hard_rejections_and_signed_interference_policies() {
    let mut reg = bundled_registry().unwrap();
    let signed_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "ggzz-int"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "InterfPaper:2026"
arxiv = "2601.12345"

[[process]]
id = "ggzz_interference"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO (destructive interference)" }
source = "InterfPaper:2026"
origin = { kind = "transcribed", locator = "Table 2, m_4l > 300 GeV", printed = "-2.45 pb" }
symbol = '\sigma_{\mathrm{int}}(gg \to ZZ)'
unit = "pb"
signed = true
value = -2.45
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 15.0, up = 12.0, correlation = "ggzz_int_scale" }
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(signed_pack).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_NLO"
process = "lhc-top:ttbar"

[[sample]]
name = "VBF_Weighted"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.09 }

[[sample]]
name = "ggZZ_Int"
process = "ggzz-int:ggzz_interference"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    // 1. XS020 (Deny by default): f_neg = 0.22 with sum_gen_weights == n_events_raw.
    let m_xs020 = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 138.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
f_neg = 0.22
"#,
    )
    .unwrap();
    let res_xs020 = build_ledger(&m_xs020, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert!(res_xs020
        .lint_report
        .has_rule(LintRule::NegativeWeightSumTrap));
    assert_eq!(res_xs020.lint_report.denied_count(), 1);
    let diag_20 = res_xs020
        .lint_report
        .diagnostics
        .iter()
        .find(|d| d.code == "XS020")
        .unwrap();
    assert_eq!(diag_20.level, LintLevel::Deny);
    assert_eq!(diag_20.sample.as_deref(), Some("TT_NLO"));

    // Suppressing XS020 with an explicit physics reason clears denied_count and records SuppressedLint.
    let m_xs020_sup = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 138.0
[[suppress]]
rule = "XS020"
reason = "Unit-rescaled synthetic MC where sum(w_i) was intentionally normalized to N_raw"
[[sample]]
name = "TT_NLO"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
f_neg = 0.22
"#,
    )
    .unwrap();
    let res_sup = build_ledger(&m_xs020_sup, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert_eq!(res_sup.lint_report.denied_count(), 0);
    assert_eq!(res_sup.ledger.payload.suppressed_lints.len(), 1);
    let sup = &res_sup.ledger.payload.suppressed_lints[0];
    assert_eq!(sup.code, "XS020");
    assert_eq!(sup.sample, "TT_NLO");
    assert!(sup.reason.contains("intentionally normalized"));

    // 2. XS021 (Warn by default, promoted to Deny under strict = true): n_eff < n_events_raw without f_neg.
    let m_xs021 = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 138.0
[[sample]]
name = "VBF_Weighted"
sum_gen_weights = 500000.0
n_events_raw = 500000
n_eff = 210000.0
"#,
    )
    .unwrap();
    let res_21_norm = build_ledger(&m_xs021, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert!(res_21_norm
        .lint_report
        .has_rule(LintRule::NonUniformWeightSumEqualsRaw));
    assert_eq!(res_21_norm.lint_report.denied_count(), 0);
    let diag_21 = res_21_norm
        .lint_report
        .diagnostics
        .iter()
        .find(|d| d.code == "XS021")
        .unwrap();
    assert_eq!(diag_21.level, LintLevel::Warn);

    let res_21_strict = build_ledger(
        &m_xs021,
        &lock,
        Some(&reg),
        LedgerOptions::new().with_strict(true),
    )
    .unwrap();
    assert_eq!(res_21_strict.lint_report.denied_count(), 1);
    assert_eq!(
        res_21_strict
            .lint_report
            .diagnostics
            .iter()
            .find(|d| d.code == "XS021")
            .unwrap()
            .level,
        LintLevel::Deny
    );

    // 3. Hard rejections for invalid bookkeeping inputs.
    let invalid_cases = [
        (
            "sum_gen_weights == 0.0",
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = 0.0
n_events_raw = 1000
"#,
        ),
        (
            "sum_gen_weights < 0.0 on non-signed sample",
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = -500.0
n_events_raw = 1000
"#,
        ),
        (
            "non-finite sum_gen_weights (NaN)",
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = nan
n_events_raw = 1000
"#,
        ),
        (
            "non-finite sum_gen_weights (Inf)",
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = inf
n_events_raw = 1000
"#,
        ),
        (
            "f_neg > 1.0",
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = 500.0
n_events_raw = 1000
f_neg = 1.01
"#,
        ),
        (
            "Cauchy-Schwarz violation n_eff > n_events_raw",
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = 500.0
n_events_raw = 1000
n_eff = 1000.5
"#,
        ),
        (
            "non-positive n_eff",
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = 500.0
n_events_raw = 1000
n_eff = 0.0
"#,
        ),
        (
            "non-positive lumi",
            r#"
schema = "xsec-ledger/0"
lumi = -10.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = 500.0
n_events_raw = 1000
"#,
        ),
    ];
    for (label, bad_toml) in invalid_cases {
        let err = LedgerManifest::from_toml_str(bad_toml).unwrap_err();
        assert!(
            matches!(
                err,
                XsecError::InvalidLedger(_) | XsecError::InvalidValue { .. }
            ),
            "case '{label}' must fail with InvalidLedger or InvalidValue, got {err:?}"
        );
    }

    // Even if a non-signed sample supplies a signed_norm_policy alongside negative sum_gen_weights,
    // `build_ledger` must still hard-reject negative `sum_gen_weights` on non-signed samples!
    let m_nonsigned_neg = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = -500.0
n_events_raw = 1000
signed_norm_policy = "algebraic_signed"
"#,
    )
    .unwrap();
    let err_ns_neg =
        build_ledger(&m_nonsigned_neg, &lock, Some(&reg), LedgerOptions::new()).unwrap_err();
    assert!(matches!(err_ns_neg, XsecError::InvalidLedger(_)));

    // 4. Signed interference sample: requires explicit signed_norm_policy, and BOTH policies
    //    produce exact self-verifying `explain_sample` and `explain_yield` derivations!
    let m_int_missing = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggZZ_Int"
sum_gen_weights = 40000.0
n_events_raw = 100000
f_neg = 0.30
"#,
    )
    .unwrap();
    let err_int =
        build_ledger(&m_int_missing, &lock, Some(&reg), LedgerOptions::new()).unwrap_err();
    assert!(
        matches!(err_int, XsecError::SignedNormalizationRequired),
        "signed sample without policy must fail with SignedNormalizationRequired, got {err_int:?}"
    );

    // Policy A: AlgebraicSigned (preserves negative sign: Y = -2.45 * 100_000 = -245_000).
    let m_alg = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggZZ_Int"
sum_gen_weights = 40000.0
n_events_raw = 100000
f_neg = 0.30
signed_norm_policy = "algebraic_signed"
"#,
    )
    .unwrap();
    let alg_ledger = build_ledger(&m_alg, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let s_alg = &alg_ledger.payload.samples["ggZZ_Int"];
    assert_eq!(
        s_alg.signed_norm_policy,
        Some(SignedNormPolicy::AlgebraicSigned)
    );
    assert!(s_alg.lumi_weight.is_signed());
    assert_rel_close(
        "AlgebraicSigned expected_yield",
        s_alg.expected_yield,
        -245_000.0,
        1e-12,
    );
    assert_rel_close(
        "AlgebraicSigned lumi_weight",
        s_alg.lumi_weight.weight(),
        -245_000.0 / 40_000.0,
        1e-12,
    );
    let rep_alg_w = alg_ledger
        .explain_sample("ggZZ_Int", &lock, Some(&reg))
        .unwrap();
    let rep_alg_y = alg_ledger
        .explain_yield("ggZZ_Int", &lock, Some(&reg))
        .unwrap();
    assert_recomputes_exact("AlgebraicSigned explain_sample", &rep_alg_w);
    assert_recomputes_exact("AlgebraicSigned explain_yield", &rep_alg_y);
    assert_latex_clean(
        "AlgebraicSigned explain_sample LaTeX",
        &rep_alg_w.render_latex(),
    );
    assert_latex_clean(
        "AlgebraicSigned explain_yield LaTeX",
        &rep_alg_y.render_latex(),
    );

    // Policy B: AbsoluteMagnitude (uses |sigma|: Y = +2.45 * 100_000 = +245_000).
    let m_abs = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggZZ_Int"
sum_gen_weights = 40000.0
n_events_raw = 100000
f_neg = 0.30
signed_norm_policy = "absolute_magnitude"
"#,
    )
    .unwrap();
    let abs_ledger = build_ledger(&m_abs, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let s_abs = &abs_ledger.payload.samples["ggZZ_Int"];
    assert_eq!(
        s_abs.signed_norm_policy,
        Some(SignedNormPolicy::AbsoluteMagnitude)
    );
    assert_rel_close(
        "AbsoluteMagnitude expected_yield",
        s_abs.expected_yield,
        245_000.0,
        1e-12,
    );
    assert_rel_close(
        "AbsoluteMagnitude lumi_weight",
        s_abs.lumi_weight.weight(),
        245_000.0 / 40_000.0,
        1e-12,
    );
    let rep_abs_w = abs_ledger
        .explain_sample("ggZZ_Int", &lock, Some(&reg))
        .unwrap();
    let rep_abs_y = abs_ledger
        .explain_yield("ggZZ_Int", &lock, Some(&reg))
        .unwrap();
    assert_recomputes_exact("AbsoluteMagnitude explain_sample", &rep_abs_w);
    assert_recomputes_exact("AbsoluteMagnitude explain_yield", &rep_abs_y);
    assert!(rep_abs_w.render_text().contains("sgn_abs"));
    assert!(rep_abs_y.render_text().contains("sgn_abs"));
    assert_latex_clean(
        "AbsoluteMagnitude explain_sample LaTeX",
        &rep_abs_w.render_latex(),
    );
    assert_latex_clean(
        "AbsoluteMagnitude explain_yield LaTeX",
        &rep_abs_y.render_latex(),
    );
}

#[test]
fn correlated_systematic_yield_propagation_matches_direct_reevaluation_and_preserves_linear_rule() {
    let mut reg = bundled_registry().unwrap();

    // Part A: Multi-sample, multi-era ledger combining:
    //  - ttbar in Summer22 + Summer22EE (100% correlated top_ttbar_scale, pdf4lhc21, m_top across eras)
    //  - W+H and W-H in Summer22EE (100% correlated higgs_wh_scale, pdf4lhc15, alphas across charge states)
    let manifest_multi = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "WpH_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:wph"
params = { m_h = 125.09 }

[[sample]]
name = "WmH_22EE"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:wmh"
params = { m_h = 125.09 }
"#,
    )
    .unwrap();
    let lock_multi = build_lock(&manifest_multi, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let ledger_manifest_multi = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"

[[sample]]
name = "TT_22"
sum_gen_weights = 10000000.0
n_events_raw = 14000000
f_neg = 0.14

[[sample]]
name = "TT_22EE"
sum_gen_weights = 30000000.0
n_events_raw = 42000000
f_neg = 0.14

[[sample]]
name = "WpH_22EE"
sum_gen_weights = 450000.0
n_events_raw = 600000
f_neg = 0.12

[[sample]]
name = "WmH_22EE"
sum_gen_weights = 350000.0
n_events_raw = 480000
f_neg = 0.13
"#,
    )
    .unwrap();
    let ledger = build_ledger(
        &ledger_manifest_multi,
        &lock_multi,
        Some(&reg),
        LedgerOptions::new(),
    )
    .unwrap()
    .ledger;

    // Expected shared correlation tags across the 4 samples.
    for expected_tag in [
        "top_ttbar_scale",
        "pdf4lhc21",
        "m_top",
        "higgs_wh_scale",
        "pdf4lhc15",
        "alphas",
    ] {
        assert!(
            ledger
                .payload
                .correlated_yield_shifts
                .contains_key(expected_tag),
            "missing correlation tag '{expected_tag}' in {:?}",
            ledger
                .payload
                .correlated_yield_shifts
                .keys()
                .collect::<Vec<_>>()
        );
    }

    assert_eq!(
        ledger.payload.correlated_yield_shifts["top_ttbar_scale"].samples,
        vec!["TT_22".to_string(), "TT_22EE".to_string()]
    );
    assert_eq!(
        ledger.payload.correlated_yield_shifts["higgs_wh_scale"].samples,
        vec!["WmH_22EE".to_string(), "WpH_22EE".to_string()]
    );

    // Direct simultaneous +1 sigma / -1 sigma re-evaluation of the ENTIRE ledger for every tag!
    let nominal_total = ledger.payload.total_expected_yield;
    let mut direct_group_dn2 = 0.0_f64;
    let mut direct_group_up2 = 0.0_f64;

    for (tag, shift) in &ledger.payload.correlated_yield_shifts {
        let mut total_up = 0.0_f64;
        let mut total_dn = 0.0_f64;
        let mut exp_up_abs = 0.0_f64;
        let mut exp_dn_abs = 0.0_f64;
        let mut expected_samples = BTreeSet::new();

        for (sname, sample) in &ledger.payload.samples {
            let mut rel_up = 0.0_f64;
            let mut rel_dn = 0.0_f64;
            if let Some(unc) = &sample.unc {
                for comp in unc.components.values() {
                    if comp.correlation.as_deref() == Some(tag.as_str()) {
                        rel_up += comp.up;
                        rel_dn += comp.down;
                        expected_samples.insert(sname.clone());
                    }
                }
            }
            // Directly recompute each sample's shifted yield `xsec * (1 +- rel) * lumi`
            let y_nom = sample.xsec_pb * sample.lumi_inv_pb;
            let y_up = (sample.xsec_pb * (1.0 + rel_up)) * sample.lumi_inv_pb;
            let y_dn = (sample.xsec_pb * (1.0 - rel_dn)) * sample.lumi_inv_pb;
            total_up += y_up;
            total_dn += y_dn;
            // Accumulate per-sample shift delta to avoid f64 catastrophic cancellation when
            // a small process shift (~350 events) sits atop a huge total ledger (~3.2e7 events).
            exp_up_abs += y_up - y_nom;
            exp_dn_abs += y_nom - y_dn;
        }

        assert_eq!(
            shift.samples,
            expected_samples.into_iter().collect::<Vec<_>>(),
            "participating sample list mismatch for tag '{tag}'"
        );
        assert_rel_close(&format!("{tag} up_yield"), shift.up_yield, total_up, 1e-12);
        assert_rel_close(
            &format!("{tag} down_yield"),
            shift.down_yield,
            total_dn,
            1e-12,
        );
        assert_rel_close(&format!("{tag} up_abs"), shift.up_abs, exp_up_abs, 1e-12);
        assert_rel_close(
            &format!("{tag} down_abs"),
            shift.down_abs,
            exp_dn_abs,
            1e-12,
        );
        assert_rel_close(
            &format!("{tag} up_rel"),
            shift.up_rel,
            exp_up_abs / nominal_total.abs(),
            1e-12,
        );
        assert_rel_close(
            &format!("{tag} down_rel"),
            shift.down_rel,
            exp_dn_abs / nominal_total.abs(),
            1e-12,
        );

        direct_group_up2 += exp_up_abs * exp_up_abs;
        direct_group_dn2 += exp_dn_abs * exp_dn_abs;
    }

    // All components on these 4 processes carry explicit correlation tags and use TotalRule::Quadrature,
    // so the total correlated shift MUST equal exact quadrature over the independent tag groups!
    let direct_tot_up_abs = direct_group_up2.sqrt();
    let direct_tot_dn_abs = direct_group_dn2.sqrt();
    let tot_shift = ledger
        .payload
        .total_correlated_yield_shift
        .expect("expected total_correlated_yield_shift");
    assert_rel_close(
        "total_correlated up_yield",
        tot_shift.up_yield,
        nominal_total + direct_tot_up_abs,
        1e-12,
    );
    assert_rel_close(
        "total_correlated down_yield",
        tot_shift.down_yield,
        nominal_total - direct_tot_dn_abs,
        1e-12,
    );
    assert_rel_close(
        "total_correlated up_rel",
        tot_shift.up_rel,
        direct_tot_up_abs / nominal_total.abs(),
        1e-12,
    );
    assert_rel_close(
        "total_correlated down_rel",
        tot_shift.down_rel,
        direct_tot_dn_abs / nominal_total.abs(),
        1e-12,
    );

    // Verify that correlated multi-era ttbar scale shift is strictly LARGER than naive uncorrelated quadrature!
    let tt22_s = ledger.payload.samples["TT_22"].expected_yield
        * ledger.payload.samples["TT_22"]
            .unc
            .as_ref()
            .unwrap()
            .components["scale"]
            .up;
    let tt22ee_s = ledger.payload.samples["TT_22EE"].expected_yield
        * ledger.payload.samples["TT_22EE"]
            .unc
            .as_ref()
            .unwrap()
            .components["scale"]
            .up;
    let naive_quad = (tt22_s * tt22_s + tt22ee_s * tt22ee_s).sqrt();
    assert!(
        ledger.payload.correlated_yield_shifts["top_ttbar_scale"].up_abs > naive_quad * 1.15,
        "correlated top_ttbar_scale shift must add linearly across eras, not in quadrature"
    );

    // Part B: Single-sample `TotalRule::Linear` (e.g. di-Higgs HH linear combination of scale+mtop & pdf+alphas).
    let hh_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "hh-linear-test"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "LHCHWG:HHLinear"
arxiv = "1910.00012"

[[process]]
id = "gghh_sm"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO FTapprox" }
source = "LHCHWG:HHLinear"
origin = { kind = "transcribed", locator = "LHCHWG HH summary, m_H = 125 GeV", printed = "34.13 fb" }
symbol = '\sigma(gg \to HH)'
unit = "fb"
value = 34.13
[process.unc]
kind = "rel_percent"
total_rule = "linear"
scale = { down = 21.0, up = 7.3, correlation = "hh_scale_mtop" }
pdf_alphas = { down = 3.0, up = 3.0, correlation = "pdf4lhc21" }
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(hh_pack).unwrap();

    let m_hh = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggHH_SM"
process = "hh-linear-test:gghh_sm"
"#,
    )
    .unwrap();
    let lock_hh = build_lock(&m_hh, &reg, LockOptions::new()).unwrap().lock;
    let lm_hh = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 300.0
[[sample]]
name = "ggHH_SM"
sum_gen_weights = 500000.0
n_events_raw = 500000
"#,
    )
    .unwrap();
    let ledger_hh = build_ledger(&lm_hh, &lock_hh, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let hh_tot = ledger_hh
        .payload
        .total_correlated_yield_shift
        .expect("single-sample HH total shift");
    let hh_sample_tot = ledger_hh.payload.samples["ggHH_SM"]
        .total_yield_shift
        .expect("sample total shift");
    assert_eq!(hh_tot, hh_sample_tot);
    // Linear sum: up = 7.3% + 3.0% = 10.3%, down = 21.0% + 3.0% = 24.0% (NOT quadrature!).
    assert_rel_close("HH linear up_rel", hh_tot.up_rel, 0.103, 1e-12);
    assert_rel_close("HH linear down_rel", hh_tot.down_rel, 0.240, 1e-12);
}

#[test]
fn ledger_lock_sha256_mismatch_and_tamper_guard() {
    let reg = bundled_registry().unwrap();
    let m_a = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22EE"
process = "lhc-top:ttbar"
[[sample]]
name = "DY_22EE"
k_factor = 1.0000
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "fxfx", includes = ["matching"] }
"#,
    )
    .unwrap();
    // Tiny 0.01% k_factor edit produces a different `lock_sha256`.
    let m_b = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22EE"
process = "lhc-top:ttbar"
[[sample]]
name = "DY_22EE"
k_factor = 1.0001
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "fxfx", includes = ["matching"] }
"#,
    )
    .unwrap();

    let lock_a = build_lock(&m_a, &reg, LockOptions::new()).unwrap().lock;
    let lock_b = build_lock(&m_b, &reg, LockOptions::new()).unwrap().lock;
    assert_ne!(lock_a.lock_sha256, lock_b.lock_sha256);

    let ledger_manifest = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
lumi = 26.6717
[[sample]]
name = "TT_22EE"
sum_gen_weights = 5000000.0
n_events_raw = 7000000
f_neg = 0.14
[[sample]]
name = "DY_22EE"
sum_gen_weights = 2000000.0
n_events_raw = 3000000
f_neg = 0.16
"#,
        lock_a.lock_sha256
    ))
    .unwrap();

    let ledger_a = build_ledger(&ledger_manifest, &lock_a, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    ledger_a.verify_against_lock(&lock_a).unwrap();

    // 1. Building with manifest pinned to lock_A against lock_B MUST fail with LedgerLockMismatch.
    let err_build =
        build_ledger(&ledger_manifest, &lock_b, Some(&reg), LedgerOptions::new()).unwrap_err();
    match err_build {
        XsecError::LedgerLockMismatch { expected, actual } => {
            assert_eq!(expected, lock_a.lock_sha256);
            assert_eq!(actual, lock_b.lock_sha256);
        }
        other => panic!("expected LedgerLockMismatch on build_ledger, got {other:?}"),
    }

    // 2. Verifying ledger_A against lock_B MUST fail with LedgerLockMismatch.
    let err_verify = ledger_a.verify_against_lock(&lock_b).unwrap_err();
    match err_verify {
        XsecError::LedgerLockMismatch { expected, actual } => {
            assert_eq!(expected, lock_a.lock_sha256);
            assert_eq!(actual, lock_b.lock_sha256);
        }
        other => panic!("expected LedgerLockMismatch on verify_against_lock, got {other:?}"),
    }

    // 3. Explaining a sample against the wrong lockfile MUST also fail with LedgerLockMismatch.
    let err_explain = ledger_a
        .explain_sample("TT_22EE", &lock_b, Some(&reg))
        .unwrap_err();
    assert!(matches!(err_explain, XsecError::LedgerLockMismatch { .. }));

    // 4. Tampering lock_A payload in memory without updating lock_sha256 fails with InvalidLock.
    let mut tampered_lock = lock_a.clone();
    tampered_lock
        .payload
        .samples
        .get_mut("TT_22EE")
        .unwrap()
        .xsec_pb = Some(924.0);
    assert!(matches!(
        ledger_a.verify_against_lock(&tampered_lock),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        build_ledger(
            &ledger_manifest,
            &tampered_lock,
            Some(&reg),
            LedgerOptions::new()
        ),
        Err(XsecError::InvalidLock(_))
    ));
}

#[test]
fn ledger_explain_sample_and_explain_yield_trace_to_primary_paper_and_clean_latex() {
    let (reg, lock) = build_run3_multi_era_lock();
    let lm = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"

[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"

[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"

[[sample]]
name = "TT_22EE"
sum_gen_weights = 81200000.0
n_events_raw = 115000000
f_neg = 0.147

[[sample]]
name = "ggF_offnode_22EE"
sum_gen_weights = 3100000.0
n_events_raw = 5000000
f_neg = 0.19
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // 1. Exact BR^2 sample (`TT_22EE`) -> traces LumiWeight and Yield to LHCTopWG + Czakon:2013goa + PDG:2024!
    let rep_w_tt = ledger.explain_sample("TT_22EE", &lock, Some(&reg)).unwrap();
    let rep_y_tt = ledger.explain_yield("TT_22EE", &lock, Some(&reg)).unwrap();
    assert_recomputes_exact("TT_22EE explain_sample", &rep_w_tt);
    assert_recomputes_exact("TT_22EE explain_yield", &rep_y_tt);
    assert_rel_close(
        "TT_22EE explain_sample value",
        rep_w_tt.value,
        ledger.payload.samples["TT_22EE"].lumi_weight.weight(),
        1e-12,
    );
    assert_rel_close(
        "TT_22EE explain_yield value",
        rep_y_tt.value,
        ledger.payload.samples["TT_22EE"].expected_yield,
        1e-12,
    );

    let txt_w_tt = rep_w_tt.render_text();
    assert!(txt_w_tt.contains("w_lumi(TT_22EE)"));
    assert!(txt_w_tt.contains("sumW"));
    assert!(txt_w_tt.contains("LHCTopWG:TtbarNNLO"));
    assert!(txt_w_tt.contains("LHCTopWG TtbarNNLO TWiki summary table"));
    assert!(txt_w_tt.contains("printed: 923.6 pb"));
    assert!(txt_w_tt.contains("Czakon:2013goa"));
    assert!(txt_w_tt.contains("PDG:2024"));

    let txt_y_tt = rep_y_tt.render_text();
    assert!(txt_y_tt.contains("expected_yield(TT_22EE)"));
    assert!(!txt_y_tt.contains("sumW"));
    assert!(txt_y_tt.contains("LHCTopWG:TtbarNNLO"));
    assert!(txt_y_tt.contains("printed: 923.6 pb"));

    assert_latex_clean("TT_22EE explain_sample LaTeX", &rep_w_tt.render_latex());
    assert_latex_clean("TT_22EE explain_yield LaTeX", &rep_y_tt.render_latex());

    // 2. Off-node interpolated sample (`ggF_offnode_22EE`, m_h = 125.25) -> traces to LHCHWG-2024-001!
    let rep_w_ggf = ledger
        .explain_sample("ggF_offnode_22EE", &lock, Some(&reg))
        .unwrap();
    let rep_y_ggf = ledger
        .explain_yield("ggF_offnode_22EE", &lock, Some(&reg))
        .unwrap();
    assert_recomputes_exact("ggF_offnode_22EE explain_sample", &rep_w_ggf);
    assert_recomputes_exact("ggF_offnode_22EE explain_yield", &rep_y_ggf);

    let txt_w_ggf = rep_w_ggf.render_text();
    assert!(txt_w_ggf.contains("LHCHWG:2024interim"));
    assert!(txt_w_ggf.contains("LHCHWG-2024-001"));
    assert!(txt_w_ggf.contains("2402.09955"));
    assert!(txt_w_ggf.contains("m_h=125.2") && txt_w_ggf.contains("m_h=125.3"));

    assert_latex_clean(
        "ggF_offnode_22EE explain_sample LaTeX",
        &rep_w_ggf.render_latex(),
    );
    assert_latex_clean(
        "ggF_offnode_22EE explain_yield LaTeX",
        &rep_y_ggf.render_latex(),
    );
}

#[test]
fn reweight_safe_transitions_exact_ratios_provenance_and_exports() {
    let mut reg = bundled_registry().unwrap();
    let pack_v1 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "custom-theory"
edition = "2025.01"
license = "CC0-1.0"
[[source]]
key = "Theory:2025"
arxiv = "2501.00001"
[[process]]
id = "sig_x"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "Theory:2025"
origin = { kind = "transcribed", locator = "Table 1 (2025)", printed = "12.5 pb" }
unit = "pb"
value = 12.5
"#,
        |_| None,
    )
    .unwrap();
    let pack_v2 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "custom-theory"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "Theory:2026"
arxiv = "2601.00002"
[[process]]
id = "sig_x"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "Theory:2026"
origin = { kind = "transcribed", locator = "Table 1 (2026)", printed = "13.25 pb" }
unit = "pb"
value = 13.25
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pack_v1).unwrap();
    reg.mount(pack_v2).unwrap();

    // Old lockfile vs new lockfile exercising ALL safe update modes:
    //  - Unchanged_TT: identical
    //  - Override_Central: central value updated (100.0 -> 104.25 pb)
    //  - BR_Update: literal BR updated (0.320 -> 0.3258)
    //  - KFactor_FilterEff: generator k_factor (1.05 -> 1.08) and filter_eff (0.80 -> 0.85) updated
    //  - Pack_Edition: pack edition updated (custom-theory@2025.01 -> custom-theory@2026.01)
    let m_old = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "Unchanged_TT"
campaign = "Summer22EE"
dataset = "/Unchanged_TT/Run3Summer22EE/NANOAODSIM"
process = "lhc-top:ttbar"

[[sample]]
name = "Override_Central"
campaign = "Summer22EE"
dataset = "/Override_Central/Run3Summer22EE/NANOAODSIM"
process = "lhc-top:ttbar"

[[sample]]
name = "BR_Update"
campaign = "Summer22EE"
dataset = "/BR_Update/Run3Summer22EE/NANOAODSIM"
process = "lhc-top:ttbar"
br = [{ value = 0.320, source = "OldPDG" }, { value = 0.320, source = "OldPDG" }]

[[sample]]
name = "KFactor_FilterEff"
campaign = "Summer22EE"
dataset = "/KFactor_FilterEff/Run3Summer22EE/NANOAODSIM"
k_factor = 1.05
filter_eff = 0.80
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "fxfx", includes = ["matching"] }

[[sample]]
name = "Pack_Edition"
campaign = "Summer22EE"
dataset = "/Pack_Edition/Run3Summer22EE/NANOAODSIM"
process = "custom-theory@2025.01:sig_x"

[[override]]
sample = "Override_Central"
set = { xsec_pb = 100.0 }
reason = "v1 benchmark"
source = "AN-2026-001"
"#,
    )
    .unwrap();

    let m_new = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "Unchanged_TT"
campaign = "Summer22EE"
dataset = "/Unchanged_TT/Run3Summer22EE/NANOAODSIM"
process = "lhc-top:ttbar"

[[sample]]
name = "Override_Central"
campaign = "Summer22EE"
dataset = "/Override_Central/Run3Summer22EE/NANOAODSIM"
process = "lhc-top:ttbar"

[[sample]]
name = "BR_Update"
campaign = "Summer22EE"
dataset = "/BR_Update/Run3Summer22EE/NANOAODSIM"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]

[[sample]]
name = "KFactor_FilterEff"
campaign = "Summer22EE"
dataset = "/KFactor_FilterEff/Run3Summer22EE/NANOAODSIM"
k_factor = 1.08
filter_eff = 0.85
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "fxfx", includes = ["matching"] }

[[sample]]
name = "Pack_Edition"
campaign = "Summer22EE"
dataset = "/Pack_Edition/Run3Summer22EE/NANOAODSIM"
process = "custom-theory@2026.01:sig_x"

[[override]]
sample = "Override_Central"
set = { xsec_pb = 104.25 }
reason = "v2 benchmark"
source = "AN-2026-002"
"#,
    )
    .unwrap();

    let old_lock = build_lock(&m_old, &reg, LockOptions::new()).unwrap().lock;
    let new_lock = build_lock(&m_new, &reg, LockOptions::new()).unwrap().lock;

    let plan = plan_reweight(&old_lock, &new_lock, Some(&reg)).unwrap();
    assert_eq!(plan.payload.kind, ReweightKind::LockXsec);
    assert!(!plan.payload.any_must_reskim);
    assert!(plan.payload.blocked_samples.is_empty());
    assert_eq!(
        plan.payload.entries["Unchanged_TT"].status,
        ReweightStatus::Unchanged
    );
    assert_eq!(
        plan.payload.entries["Override_Central"].status,
        ReweightStatus::Safe
    );
    assert_eq!(
        plan.payload.entries["BR_Update"].status,
        ReweightStatus::Safe
    );
    assert_eq!(
        plan.payload.entries["KFactor_FilterEff"].status,
        ReweightStatus::Safe
    );
    assert_eq!(
        plan.payload.entries["Pack_Edition"].status,
        ReweightStatus::Safe
    );

    for (name, entry) in &plan.payload.entries {
        assert!(!entry.must_reskim);
        assert!(entry.reasons.is_empty());
        let old_v = entry.old_value.unwrap();
        let new_v = entry.new_value.unwrap();
        let r = entry.scale_factor.unwrap();
        assert_rel_close(&format!("{name}: r * old == new"), r * old_v, new_v, 1e-12);

        let deriv = entry
            .derivation
            .as_ref()
            .expect("missing Derivation::Product");
        assert!(matches!(deriv, Derivation::Product { .. }));
        assert_rel_close(
            &format!("{name}: derivation recompute"),
            deriv.recompute_value().unwrap(),
            r,
            1e-12,
        );

        let rep = plan
            .explain_sample(name, Some(&old_lock), Some(&new_lock), Some(&reg))
            .unwrap();
        assert_recomputes_exact(&format!("{name}: plan.explain_sample"), &rep);
        assert_latex_clean(
            &format!("{name}: plan.explain_sample LaTeX"),
            &rep.render_latex(),
        );
    }

    // Check analytical ratio values for BR, k*filter_eff, and pack edition updates.
    assert_rel_close(
        "BR_Update ratio",
        plan.payload.entries["BR_Update"].scale_factor.unwrap(),
        (0.3258 / 0.320) * (0.3258 / 0.320),
        1e-12,
    );
    assert_rel_close(
        "KFactor_FilterEff ratio",
        plan.payload.entries["KFactor_FilterEff"]
            .scale_factor
            .unwrap(),
        (1.08 * 0.85) / (1.05 * 0.80),
        1e-12,
    );
    assert_rel_close(
        "Pack_Edition ratio",
        plan.payload.entries["Pack_Edition"].scale_factor.unwrap(),
        13.25 / 12.5,
        1e-12,
    );

    // CSV & JSON exports round-trip cleanly.
    let csv = plan.to_csv(false).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines[0], "sample,status,old_value,new_value,scale_factor");
    assert_eq!(lines.len(), 1 + plan.payload.entries.len());
    for line in &lines[1..] {
        let cols: Vec<&str> = line.split(',').collect();
        assert_eq!(cols.len(), 5);
        let sname = cols[0];
        let sf: f64 = cols[4].parse().unwrap();
        assert_rel_close(
            &format!("CSV scale_factor for {sname}"),
            sf,
            plan.payload.entries[sname].scale_factor.unwrap(),
            1e-12,
        );
    }

    let json = plan.to_json_pretty().unwrap();
    let reparsed = ReweightPlan::from_json_str(&json).unwrap();
    assert_eq!(reparsed, plan);

    // Ledger-to-ledger reweight: sum_gen_weights and lumi calibration fix with IDENTICAL n_events_raw!
    let lm_old = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22EE]
lumi = 26.670
unit = "inv_fb"
[[sample]]
name = "Unchanged_TT"
sum_gen_weights = 80000000.0
n_events_raw = 115000000
f_neg = 0.145
[[sample]]
name = "Pack_Edition"
sum_gen_weights = 500000.0
n_events_raw = 500000
"#,
    )
    .unwrap();
    let lm_new = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
[[sample]]
name = "Unchanged_TT"
sum_gen_weights = 81200000.0
n_events_raw = 115000000
f_neg = 0.145
[[sample]]
name = "Pack_Edition"
sum_gen_weights = 500000.0
n_events_raw = 500000
"#,
    )
    .unwrap();
    let old_ledger = build_ledger(&lm_old, &old_lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let new_ledger = build_ledger(&lm_new, &new_lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // M3: changing `sum_gen_weights` at fixed `n_events_raw` is blocked by default...
    let lplan_default = plan_ledger_reweight(&old_ledger, &new_ledger).unwrap();
    assert!(lplan_default.payload.any_must_reskim);
    assert!(lplan_default.payload.entries["Unchanged_TT"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SumGenWeightsChanged { .. })));
    assert_eq!(
        lplan_default.payload.entries["Pack_Edition"].status,
        ReweightStatus::Safe
    );

    // ...and explicitly released with `with_allow_sumw_change(true)` + audit trail!
    let lplan = plan_ledger_reweight_with_options(
        &old_ledger,
        &new_ledger,
        &ReweightOptions::new().with_allow_sumw_change(true),
    )
    .unwrap();
    assert_eq!(lplan.payload.kind, ReweightKind::LedgerWeight);
    assert!(!lplan.payload.any_must_reskim);
    assert_eq!(lplan.payload.acknowledged, vec!["allow_sumw_change"]);
    assert_eq!(
        lplan.payload.entries["Unchanged_TT"].acknowledged,
        vec!["allow_sumw_change"]
    );
    for (name, entry) in &lplan.payload.entries {
        assert!(!entry.must_reskim);
        let r = entry.scale_factor.unwrap();
        assert_rel_close(
            &format!("ledger {name}: r * w_old == w_new"),
            r * entry.old_value.unwrap(),
            entry.new_value.unwrap(),
            1e-12,
        );
        let deriv = entry.derivation.as_ref().unwrap();
        assert!(matches!(deriv, Derivation::Product { .. }));
        assert_rel_close(
            &format!("ledger {name}: recompute"),
            deriv.recompute_value().unwrap(),
            r,
            1e-12,
        );
        let rep = lplan.explain_sample(name, None, None, None).unwrap();
        assert_recomputes_exact(&format!("ledger {name}: explain_sample"), &rep);
        assert_latex_clean(
            &format!("ledger {name}: explain_sample LaTeX"),
            &rep.render_latex(),
        );
    }
    // Check analytical ledger ratio for Unchanged_TT: (L_new / sumW_new) / (L_old / sumW_old)
    let exp_tt_ratio = (26.6717 / 81_200_000.0) / (26.670 / 80_000_000.0);
    assert_rel_close(
        "ledger Unchanged_TT sumW+lumi ratio",
        lplan.payload.entries["Unchanged_TT"].scale_factor.unwrap(),
        exp_tt_ratio,
        1e-12,
    );
    assert!(lplan.to_csv(false).is_ok());
    let ljson = lplan.to_json_pretty().unwrap();
    assert_eq!(ReweightPlan::from_json_str(&ljson).unwrap(), lplan);
}

#[test]
fn reweight_unsafe_transitions_hard_block_every_reskim_reason() {
    let mut reg = bundled_registry().unwrap();
    let signed_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "interf-test"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "IntRef:2026"
arxiv = "2601.55555"
[[process]]
id = "neg_term"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "IntRef:2026"
unit = "pb"
signed = true
value = -2.0
[[process]]
id = "pos_term"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "IntRef:2026"
unit = "pb"
signed = true
value = 2.0
[[process]]
id = "zero_term"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "IntRef:2026"
unit = "pb"
signed = true
value = 0.0
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(signed_pack).unwrap();

    // Lock-level unsafe transitions:
    //  1. Safe_Anchor (control sample, unchanged)
    //  2. Energy_Shift (13.0 -> 13.6 TeV)
    //  3. Dataset_Change (dataset A -> dataset B)
    //  4. Campaign_Change (Summer22 -> Summer22EE)
    //  5. SignPolicy_Flip (signed=false -> signed=true)
    //  6. Sign_Flip (-2.0 -> +2.0 on signed interference)
    //  7. Zero_Signed (-2.0 -> 0.0 on signed interference)
    //  8. Removed_Sample (only in old)
    //  9. Added_Sample (only in new)
    // 10. Support_ExactToOffNode (m_h=125.09 exact -> m_h=125.25 off-node)
    // 11. Support_OffNodeParamShift (m_h=125.15 off-node -> m_h=125.25 off-node)
    let m_old = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "Safe_Anchor"
campaign = "Summer22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "Energy_Shift"
sqrt_s_tev = 13.0
process = "lhc-top:ttbar"

[[sample]]
name = "Dataset_Change"
dataset = "/TTto2L2Nu_v1/Run3/NANOAODSIM"
process = "lhc-top:ttbar"

[[sample]]
name = "Campaign_Change"
campaign = "Summer22"
process = "lhc-top:ttbar"

[[sample]]
name = "SignPolicy_Flip"
process = "lhc-top:ttbar"

[[sample]]
name = "Sign_Flip"
process = "interf-test:neg_term"

[[sample]]
name = "Zero_Signed"
process = "interf-test:neg_term"

[[sample]]
name = "Removed_Sample"
process = "lhc-top:ttbar"

[[sample]]
name = "Support_ExactToOffNode"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }

[[sample]]
name = "Support_OffNodeParamShift"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.15 }
"#,
    )
    .unwrap();

    let m_new = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "Safe_Anchor"
campaign = "Summer22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "Energy_Shift"
sqrt_s_tev = 13.6
process = "lhc-top:ttbar"

[[sample]]
name = "Dataset_Change"
dataset = "/TTto2L2Nu_v2/Run3/NANOAODSIM"
process = "lhc-top:ttbar"

[[sample]]
name = "Campaign_Change"
campaign = "Summer22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "SignPolicy_Flip"
process = "interf-test:pos_term"

[[sample]]
name = "Sign_Flip"
process = "interf-test:pos_term"

[[sample]]
name = "Zero_Signed"
process = "interf-test:zero_term"

[[sample]]
name = "Added_Sample"
process = "lhc-top:ttbar"

[[sample]]
name = "Support_ExactToOffNode"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }

[[sample]]
name = "Support_OffNodeParamShift"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.25 }
"#,
    )
    .unwrap();

    let old_lock = build_lock(&m_old, &reg, LockOptions::new()).unwrap().lock;
    let new_lock = build_lock(&m_new, &reg, LockOptions::new()).unwrap().lock;

    let plan = plan_reweight(&old_lock, &new_lock, Some(&reg)).unwrap();
    assert!(plan.payload.any_must_reskim);
    assert_eq!(
        plan.payload.entries["Safe_Anchor"].status,
        ReweightStatus::Unchanged
    );
    assert!(!plan.payload.entries["Safe_Anchor"].must_reskim);

    let expected_blocked = [
        "Added_Sample",
        "Campaign_Change",
        "Dataset_Change",
        "Energy_Shift",
        "Removed_Sample",
        "SignPolicy_Flip",
        "Sign_Flip",
        "Support_ExactToOffNode",
        "Support_OffNodeParamShift",
        "Zero_Signed",
    ];
    assert_eq!(
        plan.payload.blocked_samples,
        expected_blocked
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>()
    );

    for name in expected_blocked {
        let e = &plan.payload.entries[name];
        assert!(e.must_reskim, "{name} must set must_reskim=true");
        assert_eq!(e.status, ReweightStatus::MustReskim);
        assert!(
            e.scale_factor.is_none(),
            "{name} must have scale_factor=None"
        );
        assert!(
            matches!(
                plan.explain_sample(name, Some(&old_lock), Some(&new_lock), Some(&reg)),
                Err(XsecError::ReweightBlocked { .. })
            ),
            "explain_sample must reject blocked sample {name}"
        );
    }

    assert!(plan.payload.entries["Energy_Shift"]
        .reasons
        .iter()
        .any(|r| matches!(
            r,
            ReskimReason::EnergyChanged {
                old_sqrt_s_gev: 13000,
                new_sqrt_s_gev: 13600
            }
        )));
    assert!(plan.payload.entries["Dataset_Change"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::DatasetChanged { .. })));
    assert!(plan.payload.entries["Campaign_Change"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::CampaignChanged { .. })));
    assert!(plan.payload.entries["SignPolicy_Flip"]
        .reasons
        .iter()
        .any(|r| matches!(
            r,
            ReskimReason::SignPolicyChanged {
                old_signed: false,
                new_signed: true
            }
        )));
    assert!(plan.payload.entries["Sign_Flip"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SignFlipOrNonPositive { .. })));
    assert!(plan.payload.entries["Zero_Signed"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SignFlipOrNonPositive { .. })));
    assert!(plan.payload.entries["Removed_Sample"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SampleRemoved)));
    assert!(plan.payload.entries["Added_Sample"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SampleAdded)));
    assert!(plan.payload.entries["Support_ExactToOffNode"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));
    assert!(plan.payload.entries["Support_OffNodeParamShift"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));

    // Both CSV and correctionlib exports MUST refuse blocked plans unless allow_partial = true!
    assert!(matches!(
        plan.to_csv(false),
        Err(XsecError::ReweightBlocked { count: 10, .. })
    ));
    assert!(matches!(
        export_correctionlib_reweight(&plan, false),
        Err(XsecError::ReweightBlocked { count: 10, .. })
    ));

    // Partial CSV export emits ONLY Safe_Anchor.
    let partial_csv = plan.to_csv(true).unwrap();
    let partial_lines: Vec<&str> = partial_csv.lines().collect();
    assert_eq!(partial_lines.len(), 2);
    assert!(partial_lines[1].starts_with("Safe_Anchor,unchanged,"));

    // Ledger-level unsafe transitions: EraChanged, McEventsChanged (n_events_raw), and signed_norm_policy change!
    let m_ledger_lock = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Era_Shift"
process = "lhc-top:ttbar"
[[sample]]
name = "McEvents_Shift"
process = "lhc-top:ttbar"
[[sample]]
name = "SignedNorm_Shift"
process = "interf-test:neg_term"
"#,
    )
    .unwrap();
    let ledger_lock = build_lock(&m_ledger_lock, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let lm_1 = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Run2022C]
lumi = 5.0
unit = "inv_fb"
[eras.Run2022EE]
lumi = 26.7
unit = "inv_fb"

[[sample]]
name = "Era_Shift"
era = "Run2022C"
sum_gen_weights = 500000.0
n_events_raw = 700000
f_neg = 0.14

[[sample]]
name = "McEvents_Shift"
era = "Run2022EE"
sum_gen_weights = 500000.0
n_events_raw = 700000
f_neg = 0.14

[[sample]]
name = "SignedNorm_Shift"
era = "Run2022EE"
sum_gen_weights = 40000.0
n_events_raw = 100000
f_neg = 0.30
signed_norm_policy = "algebraic_signed"
"#,
    )
    .unwrap();
    let lm_2 = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Run2022C]
lumi = 5.0
unit = "inv_fb"
[eras.Run2022EE]
lumi = 26.7
unit = "inv_fb"

[[sample]]
name = "Era_Shift"
era = "Run2022EE"
sum_gen_weights = 500000.0
n_events_raw = 700000
f_neg = 0.14

[[sample]]
name = "McEvents_Shift"
era = "Run2022EE"
sum_gen_weights = 500000.0
n_events_raw = 750000
f_neg = 0.14

[[sample]]
name = "SignedNorm_Shift"
era = "Run2022EE"
sum_gen_weights = 40000.0
n_events_raw = 100000
f_neg = 0.30
signed_norm_policy = "absolute_magnitude"
"#,
    )
    .unwrap();

    let l1 = build_ledger(&lm_1, &ledger_lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let l2 = build_ledger(&lm_2, &ledger_lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let lplan = plan_ledger_reweight(&l1, &l2).unwrap();
    assert!(lplan.payload.any_must_reskim);
    assert_eq!(lplan.payload.blocked_samples.len(), 3);
    assert!(lplan.payload.entries["Era_Shift"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::EraChanged { .. })));
    assert!(lplan.payload.entries["McEvents_Shift"]
        .reasons
        .iter()
        .any(|r| matches!(
            r,
            ReskimReason::McEventsChanged {
                old_n_events_raw: 700_000,
                new_n_events_raw: 750_000
            }
        )));
    assert!(lplan.payload.entries["SignedNorm_Shift"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));
    assert!(lplan.payload.entries["SignedNorm_Shift"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SignFlipOrNonPositive { .. })));

    assert!(matches!(
        lplan.to_csv(false),
        Err(XsecError::ReweightBlocked { count: 3, .. })
    ));
    assert!(matches!(
        export_correctionlib_reweight(&lplan, false),
        Err(XsecError::ReweightBlocked { count: 3, .. })
    ));
}

// ============================================================================
// Wave 3 Audit Regression Tests (B2, B3, B4, B5, M8/MAJOR-1, M9/MAJOR-2, m1)
// ============================================================================

#[test]
fn b2_signed_interference_correlated_shifts_cancel_linearly_in_ledger_and_sum_processes() {
    use hep_xsec::{
        AsymRel, CrossSection, ProcessSumTerm, TheoryUnc, TotalRule, UncComponent, XsecUnit,
    };

    let mut reg = bundled_registry().unwrap();
    let pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "b2-signed"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "B2Ref:2026"
arxiv = "2601.22222"

[[process]]
id = "pos_sig"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "B2Ref:2026"
unit = "pb"
value = 10.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
pdf_alphas = { down = 10.0, up = 10.0, correlation = "pdf4lhc21" }

[[process]]
id = "neg_int"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "B2Ref:2026"
unit = "pb"
signed = true
value = -4.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
pdf_alphas = { down = 10.0, up = 10.0, correlation = "pdf4lhc21" }

[[process]]
id = "neg_asym"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "B2Ref:2026"
unit = "pb"
signed = true
value = -4.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 20.0, up = 10.0, correlation = "int_scale" }

[[process]]
id = "spectator"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "B2Ref:2026"
unit = "pb"
value = 0.5
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pack).unwrap();

    // 1. Sample A (Y=+1000, ±10%) + Sample B (Y=-400, ±10%, same tag):
    //    Y_tot = 600, up_yield = 660 (+60, 10%), down_yield = 540 (-60, 10%).
    let am = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "A_pos"
process = "b2-signed:pos_sig"
[[sample]]
name = "B_neg"
process = "b2-signed:neg_int"
[[sample]]
name = "C_neg_asym"
process = "b2-signed:neg_asym"
[[sample]]
name = "D_spectator"
process = "b2-signed:spectator"
"#,
    )
    .unwrap();
    let lock = build_lock(&am, &reg, LockOptions::new()).unwrap().lock;

    let lm_cancel = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "A_pos"
sum_gen_weights = 1000.0
n_events_raw = 1000
[[sample]]
name = "B_neg"
sum_gen_weights = 1000.0
n_events_raw = 1000
signed_norm_policy = "algebraic_signed"
"#,
    )
    .unwrap();
    let led = build_ledger(&lm_cancel, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    assert_rel_close("Y_tot", led.payload.total_expected_yield, 600.0, 1e-12);
    let pdf = &led.payload.correlated_yield_shifts["pdf4lhc21"];
    assert_rel_close("pdf up_yield", pdf.up_yield, 660.0, 1e-12);
    assert_rel_close("pdf down_yield", pdf.down_yield, 540.0, 1e-12);
    assert_rel_close("pdf up_abs", pdf.up_abs, 60.0, 1e-12);
    assert_rel_close("pdf down_abs", pdf.down_abs, 60.0, 1e-12);
    assert_rel_close("pdf up_rel", pdf.up_rel, 0.10, 1e-12);
    assert_rel_close("pdf down_rel", pdf.down_rel, 0.10, 1e-12);
    let tot = led.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close("total up_yield", tot.up_yield, 660.0, 1e-12);
    assert_rel_close("total down_yield", tot.down_yield, 540.0, 1e-12);
    assert_rel_close("total up_rel", tot.up_rel, 0.10, 1e-12);
    assert_rel_close("total down_rel", tot.down_rel, 0.10, 1e-12);

    // 2. Single negative sample (Y=-400, +10%/-20%): correlated_yield_shifts["int_scale"]
    //    AND total_correlated_yield_shift match s.total_yield_shift (down=-320, up=-440)!
    let lm_single_neg = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "C_neg_asym"
sum_gen_weights = 1000.0
n_events_raw = 1000
signed_norm_policy = "algebraic_signed"
"#,
    )
    .unwrap();
    let led_neg = build_ledger(&lm_single_neg, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let s_neg_shift = led_neg.payload.samples["C_neg_asym"]
        .total_yield_shift
        .unwrap();
    assert_rel_close(
        "single neg down_yield",
        s_neg_shift.down_yield,
        -320.0,
        1e-12,
    );
    assert_rel_close("single neg up_yield", s_neg_shift.up_yield, -440.0, 1e-12);
    let tag_shift = &led_neg.payload.correlated_yield_shifts["int_scale"];
    assert_rel_close("tag neg down_yield", tag_shift.down_yield, -320.0, 1e-12);
    assert_rel_close("tag neg up_yield", tag_shift.up_yield, -440.0, 1e-12);
    let tot_neg = led_neg.payload.total_correlated_yield_shift.unwrap();
    assert_eq!(tot_neg, s_neg_shift);

    // Adding a zero-unc spectator (Y=+50 -> Y_tot=-350) keeps exact signed direction:
    // down_yield = -350 - (-80) = -270, up_yield = -350 + (-40) = -390.
    let lm_neg_spec = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "C_neg_asym"
sum_gen_weights = 1000.0
n_events_raw = 1000
signed_norm_policy = "algebraic_signed"
[[sample]]
name = "D_spectator"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
    )
    .unwrap();
    let led_spec = build_ledger(&lm_neg_spec, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let tot_spec = led_spec.payload.total_correlated_yield_shift.unwrap();
    let tag_spec = &led_spec.payload.correlated_yield_shifts["int_scale"];
    assert_rel_close(
        "neg+spec tag down_yield",
        tag_spec.down_yield,
        -270.0,
        1e-12,
    );
    assert_rel_close("neg+spec tag up_yield", tag_spec.up_yield, -390.0, 1e-12);
    assert_rel_close(
        "neg+spec tot down_yield",
        tot_spec.down_yield,
        -270.0,
        1e-12,
    );
    assert_rel_close("neg+spec tot up_yield", tot_spec.up_yield, -390.0, 1e-12);

    // 3. `TheoryUnc::sum_processes`: +10 pb + signed -6 pb (±10%, shared tag "scale") -> +4 pb ±10% (not 40%!).
    let u_scale = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([(
            "scale".to_string(),
            UncComponent::new(0.10, 0.10, Some("scale".to_string())).unwrap(),
        )]),
    )
    .unwrap();
    let (sum_x, sum_u) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: "b2",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_scale,
            },
            ProcessSumTerm {
                pack_id: "b2",
                xsec: CrossSection::from_unit_signed(-6.0, XsecUnit::Pb).unwrap(),
                unc: &u_scale,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    assert_rel_close("sum_processes signed xsec", sum_x.pb(), 4.0, 1e-12);
    let sum_tot = sum_u.total().unwrap();
    assert_rel_close("sum_processes signed down", sum_tot.down, 0.10, 1e-12);
    assert_rel_close("sum_processes signed up", sum_tot.up, 0.10, 1e-12);

    // Mixed-rule (`Given` + `Quadrature`) signed cancellation MUST NOT clamp negative cross-covariance to 0!
    let u_given = TheoryUnc::new(
        TotalRule::Given,
        Some(AsymRel::symmetric(0.10).unwrap()),
        BTreeMap::from([(
            "scale".to_string(),
            UncComponent::new(0.10, 0.10, Some("scale".to_string())).unwrap(),
        )]),
    )
    .unwrap();
    let (sum_mx, sum_mu) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: "b2",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_given,
            },
            ProcessSumTerm {
                pack_id: "b2",
                xsec: CrossSection::from_unit_signed(-6.0, XsecUnit::Pb).unwrap(),
                unc: &u_scale,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    assert_rel_close("mixed signed xsec", sum_mx.pb(), 4.0, 1e-12);
    let sum_mtot = sum_mu.total().unwrap();
    assert_rel_close("mixed signed down", sum_mtot.down, 0.10, 1e-12);
    assert_rel_close("mixed signed up", sum_mtot.up, 0.10, 1e-12);
}

#[test]
fn b3_multi_era_linear_intra_sample_shared_tag_and_envelope_in_ledger_and_sum_processes() {
    use hep_xsec::{CrossSection, ProcessSumTerm, TheoryUnc, TotalRule, UncComponent};

    let mut reg = bundled_registry().unwrap();
    let pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "b3-rules"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "B3Ref:2026"
arxiv = "2601.33333"

[[process]]
id = "hh_linear"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "B3Ref:2026"
unit = "pb"
value = 1.0
[process.unc]
kind = "rel_percent"
total_rule = "linear"
scale = { down = 5.0, up = 2.2, correlation = "hh_scale" }
m_top = { down = 18.0, up = 4.0, correlation = "hh_mtop" }

[[process]]
id = "shared_tag_a"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "B3Ref:2026"
unit = "pb"
value = 10.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 3.0, up = 3.0, correlation = "T" }
ew = { down = 4.0, up = 4.0, correlation = "T" }

[[process]]
id = "shared_tag_b"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "B3Ref:2026"
unit = "pb"
value = 10.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 5.0, up = 5.0, correlation = "T" }

[[process]]
id = "env_proc"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "B3Ref:2026"
unit = "pb"
value = 1.0
[process.unc]
kind = "rel_percent"
total_rule = "envelope"
scale = { down = 10.0, up = 10.0, correlation = "S" }
ew = { down = 50.0, up = 50.0, correlation = "A" }

[[process]]
id = "quad_scale_only"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "B3Ref:2026"
unit = "pb"
value = 1.0
[process.unc]
kind = "rel_percent"
total_rule = "quadrature"
scale = { down = 10.0, up = 10.0, correlation = "S" }
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pack).unwrap();

    let am = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "HH_22"
process = "b3-rules:hh_linear"
[[sample]]
name = "HH_23"
process = "b3-rules:hh_linear"
[[sample]]
name = "SharedA"
process = "b3-rules:shared_tag_a"
[[sample]]
name = "SharedB"
process = "b3-rules:shared_tag_b"
[[sample]]
name = "Env_22"
process = "b3-rules:env_proc"
[[sample]]
name = "Env_23"
process = "b3-rules:env_proc"
[[sample]]
name = "QuadS"
process = "b3-rules:quad_scale_only"
"#,
    )
    .unwrap();
    let lock = build_lock(&am, &reg, LockOptions::new()).unwrap().lock;

    // Case 1: Multi-era `TotalRule::Linear` HH (Y=100 each -> Y_tot=200; exact = 23% = 46 events down, 6.2% = 12.4 up).
    let lm_lin = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "HH_22"
sum_gen_weights = 1000.0
n_events_raw = 1000
[[sample]]
name = "HH_23"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
    )
    .unwrap();
    let led_lin = build_ledger(&lm_lin, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let tot_lin = led_lin.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close("multi-era linear down_rel", tot_lin.down_rel, 0.23, 1e-12);
    assert_rel_close("multi-era linear up_rel", tot_lin.up_rel, 0.062, 1e-12);
    assert_rel_close(
        "multi-era linear down_yield",
        tot_lin.down_yield,
        154.0,
        1e-12,
    );
    assert_rel_close("multi-era linear up_yield", tot_lin.up_yield, 212.4, 1e-12);

    // Case 2a: Single sample with intra-sample shared tag ("T": 3% + 4% = 7% = 70 events out of 1000).
    let lm_intra1 = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "SharedA"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
    )
    .unwrap();
    let led_intra1 = build_ledger(&lm_intra1, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let tag_t1 = &led_intra1.payload.correlated_yield_shifts["T"];
    let tot_t1 = led_intra1.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close("single intra-tag T down_abs", tag_t1.down_abs, 70.0, 1e-12);
    assert_rel_close(
        "single intra-tag total down_rel",
        tot_t1.down_rel,
        0.07,
        1e-12,
    );
    assert!(tot_t1.down_rel + 1e-15 >= tag_t1.down_rel);

    // Case 2b: Two samples with intra-sample shared tag ("T": (30+40)+50 = 120 events out of 2000).
    let lm_intra2 = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "SharedA"
sum_gen_weights = 1000.0
n_events_raw = 1000
[[sample]]
name = "SharedB"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
    )
    .unwrap();
    let led_intra2 = build_ledger(&lm_intra2, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let tag_t2 = &led_intra2.payload.correlated_yield_shifts["T"];
    let tot_t2 = led_intra2.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close(
        "two-sample intra-tag T down_abs",
        tag_t2.down_abs,
        120.0,
        1e-12,
    );
    assert_rel_close(
        "two-sample intra-tag total down_rel",
        tot_t2.down_rel,
        120.0 / 2000.0,
        1e-12,
    );
    assert!(tot_t2.down_rel + 1e-15 >= tag_t2.down_rel);

    // Case 3a: Multi-era `TotalRule::Envelope` (Y=100 each; scale=10% tag "S", alt=50% tag "A" -> exact 50% = 100 events!).
    let lm_env = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "Env_22"
sum_gen_weights = 1000.0
n_events_raw = 1000
[[sample]]
name = "Env_23"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
    )
    .unwrap();
    let led_env = build_ledger(&lm_env, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let tot_env = led_env.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close("multi-era envelope down_rel", tot_env.down_rel, 0.50, 1e-12);
    assert_rel_close("multi-era envelope up_rel", tot_env.up_rel, 0.50, 1e-12);
    assert_rel_close(
        "multi-era envelope down_yield",
        tot_env.down_yield,
        100.0,
        1e-12,
    );

    // Case 3b: Mixed `Envelope` (scale=10% "S", alt=50% "A", Y=100) + `Quadrature` (scale=10% "S", Y=100):
    // Inactive `scale` on Envelope MUST NOT inject +200 covariance -> exact sqrt(50^2 + 10^2) = sqrt(2600)!
    let lm_mix_env = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "Env_22"
sum_gen_weights = 1000.0
n_events_raw = 1000
[[sample]]
name = "QuadS"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
    )
    .unwrap();
    let led_mix = build_ledger(&lm_mix_env, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let tot_mix = led_mix.payload.total_correlated_yield_shift.unwrap();
    let exp_mix_rel = libm::sqrt(50.0_f64 * 50.0 + 10.0 * 10.0) / 200.0;
    assert_rel_close(
        "mixed env+quad down_rel",
        tot_mix.down_rel,
        exp_mix_rel,
        1e-12,
    );
    assert_rel_close("mixed env+quad up_rel", tot_mix.up_rel, exp_mix_rel, 1e-12);

    // Verify BOTH Envelope cases in `TheoryUnc::sum_processes` too!
    let u_env = TheoryUnc::new(
        TotalRule::Envelope,
        None,
        BTreeMap::from([
            (
                "scale".to_string(),
                UncComponent::new(0.10, 0.10, Some("S".to_string())).unwrap(),
            ),
            (
                "alt".to_string(),
                UncComponent::new(0.50, 0.50, Some("A".to_string())).unwrap(),
            ),
        ]),
    )
    .unwrap();
    let u_quad_s = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([(
            "scale".to_string(),
            UncComponent::new(0.10, 0.10, Some("S".to_string())).unwrap(),
        )]),
    )
    .unwrap();
    let (_, sum_env) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: "p",
                xsec: CrossSection::from_pb(100.0).unwrap(),
                unc: &u_env,
            },
            ProcessSumTerm {
                pack_id: "p",
                xsec: CrossSection::from_pb(100.0).unwrap(),
                unc: &u_env,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(sum_env.total_rule, TotalRule::Envelope);
    assert_rel_close(
        "sum_processes envelope total",
        sum_env.total().unwrap().down,
        0.50,
        1e-12,
    );

    let (_, sum_mix_env) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: "p",
                xsec: CrossSection::from_pb(100.0).unwrap(),
                unc: &u_env,
            },
            ProcessSumTerm {
                pack_id: "p",
                xsec: CrossSection::from_pb(100.0).unwrap(),
                unc: &u_quad_s,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    assert_rel_close(
        "sum_processes mixed env+quad",
        sum_mix_env.total().unwrap().down,
        exp_mix_rel,
        1e-12,
    );
}

#[test]
fn b4_and_b5_reweight_blocks_exact_node_param_change_process_swap_and_ledger_sign_flips() {
    let mut reg = bundled_registry().unwrap();
    let pack_v1 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "rw-b4b5"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "RWRef:2026"
arxiv = "2601.44444"
[[process]]
id = "sig_int"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "RWRef:2026"
unit = "pb"
signed = true
value = -2.5
[[process]]
id = "sig_int_pos"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "RWRef:2026"
unit = "pb"
signed = true
value = 2.5
[[process]]
id = "upgradable"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "RWRef:2026"
unit = "pb"
value = 10.0
"#,
        |_| None,
    )
    .unwrap();
    let pack_v2 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "rw-b4b5"
edition = "2026.02"
license = "CC0-1.0"
[[source]]
key = "RWRef:2026v2"
arxiv = "2602.44444"
[[process]]
id = "sig_int"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "RWRef:2026v2"
unit = "pb"
signed = true
value = 2.5
[[process]]
id = "upgradable"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "RWRef:2026v2"
unit = "pb"
value = 11.0
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pack_v1).unwrap();
    reg.mount(pack_v2).unwrap();

    // B4: Exact-node param change (125.0 -> 126.0), process swap (ggf -> vbf),
    // and theory-anchored -> generator-anchored transition MUST block; edition upgrade of same
    // canonical (pack, slug) MUST remain Safe!
    let m_old = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ExactParamShift"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
[[sample]]
name = "ProcessSwap"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
[[sample]]
name = "AnchorDrop"
process = "lhc-top:ttbar"
generator = { xsec_pb = 923.6, source = "gen", matching = "none" }
[[sample]]
name = "EditionUpgrade"
dataset = "/Upgradable/NANOAODSIM"
process = "rw-b4b5@2026.01:upgradable"
[[sample]]
name = "DatasetChange"
dataset = "/OldDS/NANOAODSIM"
process = "lhc-top:ttbar"
[[sample]]
name = "SignedAbsFlip"
process = "rw-b4b5@2026.01:sig_int"
[[sample]]
name = "SignedDoubleFlip"
process = "rw-b4b5@2026.01:sig_int"
"#,
    )
    .unwrap();
    let m_new = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ExactParamShift"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 126.0 }
[[sample]]
name = "ProcessSwap"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.09 }
[[sample]]
name = "AnchorDrop"
generator = { xsec_pb = 923.6, source = "gen", matching = "none" }
[[sample]]
name = "EditionUpgrade"
dataset = "/Upgradable/NANOAODSIM"
process = "rw-b4b5@2026.02:upgradable"
[[sample]]
name = "DatasetChange"
dataset = "/NewDS/NANOAODSIM"
process = "lhc-top:ttbar"
[[sample]]
name = "SignedAbsFlip"
process = "rw-b4b5@2026.02:sig_int"
[[sample]]
name = "SignedDoubleFlip"
process = "rw-b4b5@2026.02:sig_int"
"#,
    )
    .unwrap();
    let l_old = build_lock(&m_old, &reg, LockOptions::new()).unwrap().lock;
    let l_new = build_lock(&m_new, &reg, LockOptions::new()).unwrap().lock;
    assert!(l_old.payload.samples["ExactParamShift"].exact_node);
    assert!(l_new.payload.samples["ExactParamShift"].exact_node);

    let lock_plan = plan_reweight(&l_old, &l_new, Some(&reg)).unwrap();
    assert_eq!(
        lock_plan.payload.entries["EditionUpgrade"].status,
        ReweightStatus::Safe
    );
    assert_rel_close(
        "EditionUpgrade ratio",
        lock_plan.payload.entries["EditionUpgrade"]
            .scale_factor
            .unwrap(),
        1.1,
        1e-12,
    );
    for blocked in ["ExactParamShift", "ProcessSwap", "AnchorDrop"] {
        let e = &lock_plan.payload.entries[blocked];
        assert!(e.must_reskim, "{blocked} must be blocked in plan_reweight");
        assert!(
            e.reasons
                .iter()
                .any(|r| matches!(r, ReskimReason::SupportChanged { .. })),
            "{blocked} expected SupportChanged, got {:?}",
            e.reasons
        );
    }

    // B5: Ledger reweight MUST block:
    //  - AbsoluteMagnitude xsec flip (-2.5 -> +2.5, same lumi_weight +0.025)
    //  - AlgebraicSigned double flip (xsec -2.5 -> +2.5 & sumW -10000 -> +10000, same lumi_weight +0.025)
    //  - Dataset change, process swap, exact-node param change
    //  - While edition upgrade of same canonical process remains Safe!
    let lm_old = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "ExactParamShift"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "ProcessSwap"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "EditionUpgrade"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "DatasetChange"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "SignedAbsFlip"
sum_gen_weights = 10000.0
n_events_raw = 10000
signed_norm_policy = "absolute_magnitude"
[[sample]]
name = "SignedDoubleFlip"
sum_gen_weights = -10000.0
n_events_raw = 10000
signed_norm_policy = "algebraic_signed"
"#,
    )
    .unwrap();
    let lm_new = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "ExactParamShift"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "ProcessSwap"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "EditionUpgrade"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "DatasetChange"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "SignedAbsFlip"
sum_gen_weights = 10000.0
n_events_raw = 10000
signed_norm_policy = "absolute_magnitude"
[[sample]]
name = "SignedDoubleFlip"
sum_gen_weights = 10000.0
n_events_raw = 10000
signed_norm_policy = "algebraic_signed"
"#,
    )
    .unwrap();

    let led_old = build_ledger(&lm_old, &l_old, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let led_new = build_ledger(&lm_new, &l_new, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    // Confirm lumi_weight really was identical (+0.025) on both sign-flip traps!
    assert_rel_close(
        "SignedAbsFlip same lumi_weight",
        led_old.payload.samples["SignedAbsFlip"]
            .lumi_weight
            .weight(),
        led_new.payload.samples["SignedAbsFlip"]
            .lumi_weight
            .weight(),
        1e-12,
    );
    assert_rel_close(
        "SignedDoubleFlip same lumi_weight",
        led_old.payload.samples["SignedDoubleFlip"]
            .lumi_weight
            .weight(),
        led_new.payload.samples["SignedDoubleFlip"]
            .lumi_weight
            .weight(),
        1e-12,
    );

    let ledger_plan = plan_ledger_reweight(&led_old, &led_new).unwrap();
    assert_eq!(
        ledger_plan.payload.entries["EditionUpgrade"].status,
        ReweightStatus::Safe
    );
    assert!(ledger_plan.payload.entries["DatasetChange"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::DatasetChanged { .. })));
    assert!(ledger_plan.payload.entries["ExactParamShift"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));
    assert!(ledger_plan.payload.entries["ProcessSwap"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));
    assert!(ledger_plan.payload.entries["SignedAbsFlip"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SignFlipOrNonPositive { .. })));
    assert!(ledger_plan.payload.entries["SignedDoubleFlip"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SignFlipOrNonPositive { .. })));
}

#[test]
fn m8_major1_reweight_plan_json_validation_and_single_lock_sha_checks() {
    let reg = bundled_registry().unwrap();
    let m1 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT"
dataset = "/TT/NANOAODSIM"
process = "lhc-top:ttbar"
filter_eff = 0.5
"#,
    )
    .unwrap();
    let m2 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT"
dataset = "/TT/NANOAODSIM"
process = "lhc-top:ttbar"
filter_eff = 0.6
"#,
    )
    .unwrap();
    let m_wrong = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT"
dataset = "/TT/NANOAODSIM"
process = "lhc-top:ttbar"
filter_eff = 0.9
"#,
    )
    .unwrap();
    let l1 = build_lock(&m1, &reg, LockOptions::new()).unwrap().lock;
    let l2 = build_lock(&m2, &reg, LockOptions::new()).unwrap().lock;
    let l_wrong = build_lock(&m_wrong, &reg, LockOptions::new()).unwrap().lock;
    let plan = plan_reweight(&l1, &l2, Some(&reg)).unwrap();

    // Single-lock explain_sample calls MUST check SHA-256 individually!
    assert!(matches!(
        plan.explain_sample("TT", Some(&l_wrong), None, Some(&reg)),
        Err(XsecError::InvalidLock(_))
    ));
    assert!(matches!(
        plan.explain_sample("TT", None, Some(&l_wrong), Some(&reg)),
        Err(XsecError::InvalidLock(_))
    ));
    // Valid single-lock calls succeed.
    assert!(plan
        .explain_sample("TT", Some(&l1), None, Some(&reg))
        .is_ok());
    assert!(plan
        .explain_sample("TT", None, Some(&l2), Some(&reg))
        .is_ok());

    // Forged ReweightPlan JSON payloads MUST all be rejected by `from_json_str`!
    let sha_a = "a".repeat(64);
    let sha_b = "b".repeat(64);
    let forged_cases = [
        // 1. Unknown top-level field
        format!(
            r#"{{"schema":"xsec-reweight/0","kind":"lock_xsec","old_sha256":"{sha_a}","new_sha256":"{sha_b}","entries":{{}},"any_must_reskim":false,"unknown_field":1}}"#
        ),
        // 2. status="must_reskim" with must_reskim=false and scale_factor=1.0
        format!(
            r#"{{"schema":"xsec-reweight/0","kind":"lock_xsec","old_sha256":"{sha_a}","new_sha256":"{sha_b}","entries":{{"S":{{"name":"S","status":"must_reskim","old_value":1.0,"new_value":1.0,"scale_factor":1.0,"must_reskim":false}}}},"any_must_reskim":false,"blocked_samples":[]}}"#
        ),
        // 3. status="safe" with must_reskim=true
        format!(
            r#"{{"schema":"xsec-reweight/0","kind":"lock_xsec","old_sha256":"{sha_a}","new_sha256":"{sha_b}","entries":{{"S":{{"name":"S","status":"safe","old_value":1.0,"new_value":2.0,"scale_factor":null,"must_reskim":true}}}},"any_must_reskim":true,"blocked_samples":["S"]}}"#
        ),
        // 4. status="safe" with scale_factor=null
        format!(
            r#"{{"schema":"xsec-reweight/0","kind":"lock_xsec","old_sha256":"{sha_a}","new_sha256":"{sha_b}","entries":{{"S":{{"name":"S","status":"safe","old_value":1.0,"new_value":2.0,"scale_factor":null,"must_reskim":false}}}},"any_must_reskim":false,"blocked_samples":[]}}"#
        ),
        // 5. Blocked entry omitted from blocked_samples
        format!(
            r#"{{"schema":"xsec-reweight/0","kind":"lock_xsec","old_sha256":"{sha_a}","new_sha256":"{sha_b}","entries":{{"S":{{"name":"S","status":"must_reskim","old_value":1.0,"new_value":2.0,"scale_factor":null,"must_reskim":true}}}},"any_must_reskim":true,"blocked_samples":[]}}"#
        ),
        // 6. Unsorted blocked_samples
        format!(
            r#"{{"schema":"xsec-reweight/0","kind":"lock_xsec","old_sha256":"{sha_a}","new_sha256":"{sha_b}","entries":{{"A":{{"name":"A","status":"must_reskim","must_reskim":true}},"B":{{"name":"B","status":"must_reskim","must_reskim":true}}}},"any_must_reskim":true,"blocked_samples":["B","A"]}}"#
        ),
    ];
    for (idx, bad_json) in forged_cases.iter().enumerate() {
        assert!(
            ReweightPlan::from_json_str(bad_json).is_err(),
            "forged ReweightPlan case {idx} should have been rejected: {bad_json}"
        );
    }
}

#[test]
fn m9_major2_m1_lumi_weight_serde_sha256_empty_correlation_and_ledger_semantics() {
    use hep_xsec::{LumiWeight, TheoryUnc, UncComponent};

    // 1. LumiWeight serde rejects non-positive unsigned, unknown fields, and non-finite inputs.
    assert!(serde_json::from_str::<LumiWeight>(r#"{"value": -1.0, "signed": false}"#).is_err());
    assert!(serde_json::from_str::<LumiWeight>(r#"{"value": 0.0}"#).is_err());
    assert!(serde_json::from_str::<LumiWeight>(r#"{"value": 1.0, "extra": 42}"#).is_err());
    let ok_unsigned: LumiWeight = serde_json::from_str(r#"{"value": 2.5}"#).unwrap();
    assert!(!ok_unsigned.is_signed());
    assert_rel_close("LumiWeight unsigned", ok_unsigned.weight(), 2.5, 1e-12);
    let ok_signed: LumiWeight = serde_json::from_str(r#"{"value": -2.5, "signed": true}"#).unwrap();
    assert!(ok_signed.is_signed());
    assert_rel_close("LumiWeight signed", ok_signed.weight(), -2.5, 1e-12);

    // 2. Empty or whitespace correlation tags rejected by both `UncComponent::new` and `TheoryUnc::validate`.
    assert!(UncComponent::new(0.05, 0.05, Some(String::new())).is_err());
    assert!(UncComponent::new(0.05, 0.05, Some("   ".to_string())).is_err());
    let bad_unc: TheoryUnc = serde_json::from_str(
        r#"{"total_rule":"quadrature","components":{"scale":{"down":0.05,"up":0.05,"correlation":""}}}"#,
    )
    .unwrap();
    assert!(bad_unc.validate().is_err());

    // 3. LedgerManifest: missing `[[sample]]`, empty `sample = []`, invalid 64-hex `lock_sha256`,
    //    impossible `f_neg`/`sum_gen_weights`, and unknown `[[suppress]]` rule ALL rejected!
    let bad_manifests = [
        r#"schema = "xsec-ledger/0"
lumi = 100.0"#,
        r#"schema = "xsec-ledger/0"
lumi = 100.0
sample = []"#,
        r#"schema = "xsec-ledger/0"
lock_sha256 = "not-a-valid-sha"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 100.0
n_events_raw = 100"#,
        r#"schema = "xsec-ledger/0"
lock_sha256 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 100.0
n_events_raw = 100"#,
        r#"schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 100.0
n_events_raw = 100
f_neg = 1.0"#,
        r#"schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = -100.0
n_events_raw = 100
f_neg = 0.0
signed_norm_policy = "algebraic_signed""#,
        r#"schema = "xsec-ledger/0"
lumi = 100.0
[[suppress]]
rule = "XS999"
reason = "bogus rule"
[[sample]]
name = "TT"
sum_gen_weights = 100.0
n_events_raw = 100"#,
    ];
    for (idx, toml) in bad_manifests.iter().enumerate() {
        assert!(
            LedgerManifest::from_toml_str(toml).is_err(),
            "bad manifest case {idx} should fail validation:\n{toml}"
        );
    }

    // 4. `NormLedger::from_json_str` rejects invalid `lock_sha256`, non-signed `expected_yield <= 0`,
    //    and signed sample missing `signed_norm_policy` (even with recomputed valid `ledger_sha256`!).
    let reg = bundled_registry().unwrap();
    let am = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let lock = build_lock(&am, &reg, LockOptions::new()).unwrap().lock;
    let lm = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
    )
    .unwrap();
    let base_ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // 4a. Non-64-hex lock_sha256 rejected by `NormLedger::from_payload`.
    let mut bad_sha_payload = base_ledger.payload.clone();
    bad_sha_payload.lock_sha256 = "short".to_string();
    assert!(NormLedger::from_payload(bad_sha_payload).is_err());

    // 4b. Non-signed sample with expected_yield <= 0 rejected by `from_json_str`.
    let mut bad_yield_payload = base_ledger.payload.clone();
    bad_yield_payload
        .samples
        .get_mut("TT")
        .unwrap()
        .expected_yield = -10.0;
    let forged_yield = NormLedger::from_payload(bad_yield_payload)
        .unwrap()
        .to_canonical_json()
        .unwrap();
    assert!(NormLedger::from_json_str(&forged_yield).is_err());

    // 4c. Signed sample missing `signed_norm_policy` rejected by `from_json_str`.
    let mut bad_signed_payload = base_ledger.payload.clone();
    {
        let s = bad_signed_payload.samples.get_mut("TT").unwrap();
        s.signed = true;
        s.signed_norm_policy = None;
    }
    let forged_signed = NormLedger::from_payload(bad_signed_payload)
        .unwrap()
        .to_canonical_json()
        .unwrap();
    assert!(NormLedger::from_json_str(&forged_signed).is_err());
}

// ============================================================================
// Pre-Tag v0.2.0 Hardening Regression Tests (B1, B3, M1, M2, M3, M11)
// ============================================================================

#[test]
fn b1_ledger_cross_era_correlation_bbh_ggf_hbb_ttbar_br_and_linear_hh() {
    let mut reg = bundled_registry().unwrap();

    // 1. Two eras of `yr4:bbh` at m_h = 125.0 GeV (13 TeV):
    //    must correlate 100% under `lhc-higgs-wg:bbh/total` with combined shift EXACTLY 0.239 / 0.202!
    let m_bbh = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "bbH_2016"
campaign = "Run2_2016"
dataset = "/bbH_2016/NANOAODSIM"
process = "lhc-higgs-wg@yr4:bbh"
params = { m_h = 125.0 }
[[sample]]
name = "bbH_2018"
campaign = "Run2_2018"
dataset = "/bbH_2018/NANOAODSIM"
process = "lhc-higgs-wg@yr4:bbh"
params = { m_h = 125.0 }
"#,
    )
    .unwrap();
    let lock_bbh = build_lock(&m_bbh, &reg, LockOptions::new()).unwrap().lock;
    let lm_bbh = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Run2_2016]
lumi = 36.31
unit = "inv_fb"
[eras.Run2_2018]
lumi = 59.83
unit = "inv_fb"
[[sample]]
name = "bbH_2016"
sum_gen_weights = 100000.0
n_events_raw = 100000
f_neg = 0.0
[[sample]]
name = "bbH_2018"
sum_gen_weights = 200000.0
n_events_raw = 200000
f_neg = 0.0
"#,
    )
    .unwrap();
    let led_bbh = build_ledger(&lm_bbh, &lock_bbh, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let bbh_tag = led_bbh
        .payload
        .correlated_yield_shifts
        .get("lhc-higgs-wg:bbh/total")
        .expect("expected canonical tag lhc-higgs-wg:bbh/total");
    assert_eq!(bbh_tag.samples, vec!["bbH_2016", "bbH_2018"]);
    let bbh_tot = led_bbh.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close("bbH 2-era down_rel", bbh_tot.down_rel, 0.239, 1e-12);
    assert_rel_close("bbH 2-era up_rel", bbh_tot.up_rel, 0.202, 1e-12);

    // 2. Two eras of `yr4:ggf * br_h_to_bb` at m_h = 125.0 GeV (13 TeV):
    //    `higgs_ggf_thu` survives, `pdf4lhc15` survives, `lhc-higgs-wg:br_h_to_bb` correlates across eras,
    //    and combined relative shift is EXACTLY sqrt(0.067^2+0.032^2+0.0174^2) / sqrt(0.046^2+0.032^2+0.0171^2)
    //    (~ 0.07626 / 0.05859)!
    let m_ggf = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "ggF_Hbb_2016"
campaign = "Run2_2016"
dataset = "/GluGluHToBB_2016/NANOAODSIM"
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]
[[sample]]
name = "ggF_Hbb_2018"
campaign = "Run2_2018"
dataset = "/GluGluHToBB_2018/NANOAODSIM"
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.0 }
br = ["lhc-higgs-wg@yr4:br_h_to_bb"]
"#,
    )
    .unwrap();
    let lock_ggf = build_lock(&m_ggf, &reg, LockOptions::new()).unwrap().lock;
    let lm_ggf = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Run2_2016]
lumi = 36.31
unit = "inv_fb"
[eras.Run2_2018]
lumi = 59.83
unit = "inv_fb"
[[sample]]
name = "ggF_Hbb_2016"
sum_gen_weights = 100000.0
n_events_raw = 100000
f_neg = 0.0
[[sample]]
name = "ggF_Hbb_2018"
sum_gen_weights = 200000.0
n_events_raw = 200000
f_neg = 0.0
"#,
    )
    .unwrap();
    let led_ggf = build_ledger(&lm_ggf, &lock_ggf, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    assert_eq!(
        led_ggf.payload.correlated_yield_shifts["higgs_ggf_thu"].samples,
        vec!["ggF_Hbb_2016", "ggF_Hbb_2018"]
    );
    assert_eq!(
        led_ggf.payload.correlated_yield_shifts["pdf4lhc15"].samples,
        vec!["ggF_Hbb_2016", "ggF_Hbb_2018"]
    );
    assert_eq!(
        led_ggf.payload.correlated_yield_shifts["lhc-higgs-wg:br_h_to_bb"].samples,
        vec!["ggF_Hbb_2016", "ggF_Hbb_2018"]
    );
    let exp_ggf_dn = libm::sqrt(0.067_f64.powi(2) + 0.032_f64.powi(2) + 0.0174_f64.powi(2));
    let exp_ggf_up = libm::sqrt(0.046_f64.powi(2) + 0.032_f64.powi(2) + 0.0171_f64.powi(2));
    let ggf_tot = led_ggf.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close(
        "ggF*Hbb 2-era down_rel",
        ggf_tot.down_rel,
        exp_ggf_dn,
        1e-12,
    );
    assert_rel_close("ggF*Hbb 2-era up_rel", ggf_tot.up_rel, exp_ggf_up, 1e-12);
    assert!((ggf_tot.down_rel - 0.07626).abs() < 1e-5);
    assert!((ggf_tot.up_rel - 0.05859).abs() < 1e-5);

    // 3. `TT_22` + `TT_22EE` with `br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]`:
    //    `pdg-br:w_to_lnu` correlates across BOTH eras with exact 2 * 0.83% = 1.66% shift!
    let m_tt = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22"
campaign = "Summer22"
dataset = "/TTto2L2Nu_22/NANOAODSIM"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
dataset = "/TTto2L2Nu_22EE/NANOAODSIM"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
"#,
    )
    .unwrap();
    let lock_tt = build_lock(&m_tt, &reg, LockOptions::new()).unwrap().lock;
    let lm_tt = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
[[sample]]
name = "TT_22"
sum_gen_weights = 50000000.0
n_events_raw = 70000000
f_neg = 0.145
[[sample]]
name = "TT_22EE"
sum_gen_weights = 80000000.0
n_events_raw = 115000000
f_neg = 0.145
"#,
    )
    .unwrap();
    let led_tt = build_ledger(&lm_tt, &lock_tt, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let br_shift = led_tt
        .payload
        .correlated_yield_shifts
        .get("pdg-br:w_to_lnu")
        .expect("expected pdg-br:w_to_lnu correlated shift across eras");
    assert_eq!(br_shift.samples, vec!["TT_22", "TT_22EE"]);
    // PDG w_to_lnu = 3 * 0.1086 = 0.3258 with +/- 0.0027 abs unc (0.0027 / 0.3258 ~= 0.8287%),
    // scaled linearly by 2x for BR^2 -> 2 * (0.0027 / 0.3258) ~= 1.6575%.
    let (_, w_br) = reg.resolve_br("pdg-br:w_to_lnu").unwrap();
    let (_, w_br_unc) = w_br.evaluate(&BTreeMap::new()).unwrap();
    let exp_br2_rel = 2.0 * w_br_unc.total().unwrap().up;
    assert_rel_close("TT 2-era BR^2 up_rel", br_shift.up_rel, exp_br2_rel, 1e-12);
    assert_rel_close(
        "TT 2-era BR^2 down_rel",
        br_shift.down_rel,
        exp_br2_rel,
        1e-12,
    );

    // 4. Two eras of a `TotalRule::Linear` HH process correlate 100% under `<pack>:<slug>/total`!
    let hh_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "hh-b1-corr"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "HHB1:2026"
arxiv = "2601.77777"
[[process]]
id = "hh"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "HHB1:2026"
unit = "pb"
value = 0.03413
[process.unc]
kind = "rel_percent"
total_rule = "linear"
scale = [21.0, 7.3]
m_top = [3.0, 3.0]
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(hh_pack).unwrap();
    let m_hh2 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "HH_22"
campaign = "Summer22"
process = "hh-b1-corr:hh"
[[sample]]
name = "HH_22EE"
campaign = "Summer22EE"
process = "hh-b1-corr:hh"
"#,
    )
    .unwrap();
    let lock_hh2 = build_lock(&m_hh2, &reg, LockOptions::new()).unwrap().lock;
    let lm_hh2 = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
[[sample]]
name = "HH_22"
sum_gen_weights = 100000.0
n_events_raw = 100000
f_neg = 0.0
[[sample]]
name = "HH_22EE"
sum_gen_weights = 200000.0
n_events_raw = 200000
f_neg = 0.0
"#,
    )
    .unwrap();
    let led_hh2 = build_ledger(&lm_hh2, &lock_hh2, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    assert_eq!(
        led_hh2.payload.correlated_yield_shifts["hh-b1-corr:hh/total"].samples,
        vec!["HH_22", "HH_22EE"]
    );
    let hh2_tot = led_hh2.payload.total_correlated_yield_shift.unwrap();
    assert_rel_close("HH 2-era Linear down_rel", hh2_tot.down_rel, 0.240, 1e-12);
    assert_rel_close("HH 2-era Linear up_rel", hh2_tot.up_rel, 0.103, 1e-12);
}

#[test]
fn b3_reweight_plan_authentication_and_self_check_rejects_every_forgery() {
    let reg = bundled_registry().unwrap();
    let m1 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_Safe"
dataset = "/TT_Safe/NANOAODSIM"
process = "lhc-top:ttbar"
filter_eff = 0.5
[[sample]]
name = "TT_Unchanged"
dataset = "/TT_Unchanged/NANOAODSIM"
process = "lhc-top:ttbar"
[[sample]]
name = "TT_Blocked"
dataset = "/TT_OldDS/NANOAODSIM"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let m2 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_Safe"
dataset = "/TT_Safe/NANOAODSIM"
process = "lhc-top:ttbar"
filter_eff = 0.6
[[sample]]
name = "TT_Unchanged"
dataset = "/TT_Unchanged/NANOAODSIM"
process = "lhc-top:ttbar"
[[sample]]
name = "TT_Blocked"
dataset = "/TT_NewDS/NANOAODSIM"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let l1 = build_lock(&m1, &reg, LockOptions::new()).unwrap().lock;
    let l2 = build_lock(&m2, &reg, LockOptions::new()).unwrap().lock;
    let valid_plan = plan_reweight(&l1, &l2, Some(&reg)).unwrap();
    assert!(valid_plan.verify_hash().is_ok());

    let valid_json = valid_plan.to_json_pretty().unwrap();
    assert_eq!(
        ReweightPlan::from_json_str(&valid_json).unwrap(),
        valid_plan
    );

    // 1. Tampered `plan_sha256` rejected by `from_json_str` and `verify_hash`.
    let mut bad_hash = valid_plan.clone();
    bad_hash.plan_sha256 = "0".repeat(64);
    assert!(matches!(
        bad_hash.verify_hash(),
        Err(XsecError::InvalidReweightPlan(_))
    ));
    let bad_hash_json = serde_json::to_string(&bad_hash).unwrap();
    assert!(matches!(
        ReweightPlan::from_json_str(&bad_hash_json),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // 2. Non-64-hex `old_sha256` / uppercase `new_sha256` rejected even when resealed!
    let mut bad_old_sha = valid_plan.payload.clone();
    bad_old_sha.old_sha256 = "not-64-hex".into();
    assert!(matches!(
        ReweightPlan::from_payload(bad_old_sha),
        Err(XsecError::InvalidReweightPlan(_))
    ));
    let mut bad_new_sha = valid_plan.payload.clone();
    bad_new_sha.new_sha256 = "A".repeat(64);
    assert!(matches!(
        ReweightPlan::from_payload(bad_new_sha),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // 3. Forged `scale_factor` (1.5 instead of 1.2) rejected even if resealed!
    let mut forged_sf = valid_plan.payload.clone();
    forged_sf.entries.get_mut("TT_Safe").unwrap().scale_factor = Some(1.5);
    assert!(matches!(
        ReweightPlan::from_payload(forged_sf.clone()),
        Err(XsecError::InvalidReweightPlan(_))
    ));
    // Also verify `from_json_str` catches it if manually resealed at JSON level.
    let mut raw_sf_plan = valid_plan.clone();
    raw_sf_plan.payload = forged_sf;
    assert!(matches!(
        raw_sf_plan.verify_hash(),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // 4. `Unchanged` with `scale_factor != 1.0` rejected!
    let mut bad_unchanged = valid_plan.payload.clone();
    {
        let e = bad_unchanged.entries.get_mut("TT_Unchanged").unwrap();
        e.new_value = Some(e.old_value.unwrap() * 1.05);
        e.scale_factor = Some(1.05);
        e.derivation = None;
    }
    assert!(matches!(
        ReweightPlan::from_payload(bad_unchanged),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // 5. Blocked entry flipped to safe without clearing `reasons` OR missing `scale_factor` rejected!
    let mut flipped_with_reasons = valid_plan.payload.clone();
    {
        let e = flipped_with_reasons.entries.get_mut("TT_Blocked").unwrap();
        e.status = ReweightStatus::Safe;
        e.must_reskim = false;
        e.scale_factor = Some(1.0);
        // reasons still non-empty -> MUST fail!
    }
    flipped_with_reasons.blocked_samples.clear();
    flipped_with_reasons.any_must_reskim = false;
    assert!(matches!(
        ReweightPlan::from_payload(flipped_with_reasons),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // 6. `must_reskim = true` with empty `reasons` rejected!
    let mut blocked_no_reasons = valid_plan.payload.clone();
    blocked_no_reasons
        .entries
        .get_mut("TT_Blocked")
        .unwrap()
        .reasons
        .clear();
    assert!(matches!(
        ReweightPlan::from_payload(blocked_no_reasons),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // 7. `must_reskim = true` with non-null `scale_factor` or `derivation` rejected!
    let mut blocked_with_sf = valid_plan.payload.clone();
    blocked_with_sf
        .entries
        .get_mut("TT_Blocked")
        .unwrap()
        .scale_factor = Some(1.0);
    assert!(matches!(
        ReweightPlan::from_payload(blocked_with_sf),
        Err(XsecError::InvalidReweightPlan(_))
    ));
    let mut blocked_with_deriv = valid_plan.payload.clone();
    blocked_with_deriv
        .entries
        .get_mut("TT_Blocked")
        .unwrap()
        .derivation = Some(Derivation::Literal {
        label: "bogus".into(),
        unit_label: None,
        value: 1.0,
        note: None,
    });
    assert!(matches!(
        ReweightPlan::from_payload(blocked_with_deriv),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // 8. Safe entry with tampered `derivation` disagreeing with `scale_factor` rejected!
    let mut bad_deriv = valid_plan.payload.clone();
    bad_deriv.entries.get_mut("TT_Safe").unwrap().derivation = Some(Derivation::Literal {
        label: "forged".into(),
        unit_label: None,
        value: 9.99,
        note: None,
    });
    assert!(matches!(
        ReweightPlan::from_payload(bad_deriv),
        Err(XsecError::InvalidReweightPlan(_))
    ));
}

#[test]
fn m1_ledger_lints_xs022_xs023_xs024_era_sqrt_s_and_per_sample_suppress() {
    let reg = bundled_registry().unwrap();
    let am = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
campaign = "Summer22EE_typo"
dataset = "/S1/NANOAODSIM"
process = "lhc-top:ttbar"
[[sample]]
name = "S2"
campaign = "Summer22EE"
dataset = "/S2/NANOAODSIM"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let lock = build_lock(&am, &reg, LockOptions::new()).unwrap().lock;

    // 1. Typo'd campaign + `[eras]` + global `lumi` fires XS022 (Deny) -> `build_ledger_checked` fails!
    //    Unused `[eras.UnusedEra]` fires XS023 (Warn)!
    //    `sum_gen_weights == n_events_raw` with neither `f_neg` nor `n_eff` fires XS024 (Info)!
    let lm = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 26.6717
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
sqrt_s_tev = 13.6
[eras.UnusedEra]
lumi = 7.9804
unit = "inv_fb"
[[sample]]
name = "S1"
sum_gen_weights = 100000.0
n_events_raw = 100000
f_neg = 0.0
[[sample]]
name = "S2"
sum_gen_weights = 50000.0
n_events_raw = 50000
"#,
    )
    .unwrap();
    let out = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert!(
        out.lint_report
            .diagnostics
            .iter()
            .any(|d| d.code == LintRule::EraFallbackToGlobalLumi.code()
                && d.level == LintLevel::Deny
                && d.sample.as_deref() == Some("S1")),
        "expected XS022 Deny on S1, got {:?}",
        out.lint_report.diagnostics
    );
    assert!(
        out.lint_report
            .diagnostics
            .iter()
            .any(|d| d.code == LintRule::UnusedEra.code()
                && d.level == LintLevel::Warn
                && d.message.contains("UnusedEra")),
        "expected XS023 Warn on UnusedEra, got {:?}",
        out.lint_report.diagnostics
    );
    assert!(
        out.lint_report
            .diagnostics
            .iter()
            .any(|d| d.code == LintRule::RawSumWeightsFnegOmitted.code()
                && d.level == LintLevel::Info
                && d.sample.as_deref() == Some("S2")),
        "expected XS024 Info on S2, got {:?}",
        out.lint_report.diagnostics
    );
    // S1 declared `f_neg = 0.0`, so XS024 must NOT fire on S1!
    assert!(
        !out.lint_report
            .diagnostics
            .iter()
            .any(|d| d.code == LintRule::RawSumWeightsFnegOmitted.code()
                && d.sample.as_deref() == Some("S1")),
        "XS024 must not fire when f_neg = 0.0 is declared"
    );

    // `build_ledger_checked` refuses when denied_count > 0!
    let checked_err =
        build_ledger_checked(&lm, &lock, Some(&reg), LedgerOptions::new()).unwrap_err();
    assert!(
        matches!(checked_err, XsecError::LintDenied { denied: 1 }),
        "expected LintDenied {{ denied: 1 }}, got {checked_err:?}"
    );

    // 2. `EraLumiSpec.sqrt_s_tev` mismatch (13.0 vs locked 13.6) returns Err(InvalidLedger)!
    let lm_bad_energy = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
sqrt_s_tev = 13.0
[[sample]]
name = "S2"
sum_gen_weights = 50000.0
n_events_raw = 50000
f_neg = 0.0
"#,
    )
    .unwrap();
    let energy_err =
        build_ledger(&lm_bad_energy, &lock, Some(&reg), LedgerOptions::new()).unwrap_err();
    assert!(
        matches!(energy_err, XsecError::InvalidLedger(ref m) if m.contains("sqrt_s")),
        "expected InvalidLedger on era sqrt_s mismatch, got {energy_err:?}"
    );

    // 3. Per-sample `[[suppress]]` in `build_ledger`: suppressing ONLY `S1` leaves `S2` denied!
    let am_two = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
process = "lhc-top:ttbar"
[[sample]]
name = "S2"
process = "lhc-top:ttbar"
"#,
    )
    .unwrap();
    let lock_two = build_lock(&am_two, &reg, LockOptions::new()).unwrap().lock;
    let lm_per_sample_sup = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 26.6717
[[suppress]]
rule = "XS020"
sample = "S1"
reason = "S1 verified unweighted externally"
[[sample]]
name = "S1"
sum_gen_weights = 100000.0
n_events_raw = 100000
f_neg = 0.15
[[sample]]
name = "S2"
sum_gen_weights = 100000.0
n_events_raw = 100000
f_neg = 0.15
"#,
    )
    .unwrap();
    let out_sup = build_ledger(
        &lm_per_sample_sup,
        &lock_two,
        Some(&reg),
        LedgerOptions::new(),
    )
    .unwrap();
    assert_eq!(out_sup.ledger.payload.suppressed_lints.len(), 1);
    assert_eq!(out_sup.ledger.payload.suppressed_lints[0].sample, "S1");
    assert_eq!(out_sup.ledger.payload.suppressed_lints[0].code, "XS020");
    assert_eq!(out_sup.lint_report.denied_count(), 1);
    assert!(
        !out_sup
            .lint_report
            .diagnostics
            .iter()
            .any(|d| d.code == "XS020" && d.sample.as_deref() == Some("S1")),
        "S1 XS020 must be suppressed"
    );
    assert!(out_sup
        .lint_report
        .diagnostics
        .iter()
        .any(|d| d.code == "XS020"
            && d.sample.as_deref() == Some("S2")
            && d.level == LintLevel::Deny));
    assert!(matches!(
        build_ledger_checked(
            &lm_per_sample_sup,
            &lock_two,
            Some(&reg),
            LedgerOptions::new()
        ),
        Err(XsecError::LintDenied { denied: 1 })
    ));

    // 4. Per-sample `LintSuppression.sample` in `build_lock`:
    //    `sample = "S1"` suppresses `S1` (leaving `S2` unsuppressed), while `sample = "OTHER"`
    //    on `S2` does NOT suppress `S2`!
    let am_lock_sup = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "S1"
process = "lhc-top:ttbar"
generator = { xsec_pb = 200.0, source = "gen", matching = "none" }
allow_lints = [{ rule = "XS008", sample = "S1", reason = "S1 intentional large k-factor" }]
[[sample]]
name = "S2"
process = "lhc-top:ttbar"
generator = { xsec_pb = 200.0, source = "gen", matching = "none" }
allow_lints = [{ rule = "XS008", sample = "OTHER", reason = "wrong sample name" }]
"#,
    )
    .unwrap();
    let lock_sup_out = build_lock(&am_lock_sup, &reg, LockOptions::new()).unwrap();
    assert_eq!(lock_sup_out.lock.payload.suppressed_lints.len(), 1);
    assert_eq!(lock_sup_out.lock.payload.suppressed_lints[0].sample, "S1");
    assert_eq!(lock_sup_out.lock.payload.suppressed_lints[0].code, "XS008");
    assert!(
        !lock_sup_out
            .lint_report
            .diagnostics
            .iter()
            .any(|d| d.code == "XS008" && d.sample.as_deref() == Some("S1")),
        "expected S1 XS008 suppressed, got {:?}",
        lock_sup_out.lint_report.diagnostics
    );
    assert!(
        lock_sup_out
            .lint_report
            .diagnostics
            .iter()
            .any(|d| d.code == "XS008" && d.sample.as_deref() == Some("S2")),
        "expected S2 XS008 NOT suppressed when allow_lints.sample = OTHER, got {:?}",
        lock_sup_out.lint_report.diagnostics
    );
}

#[test]
fn m2_and_m3_reweight_identity_model_overrides_separate_registries_and_formatting() {
    // Two separate registries to test `old_registry` / `new_registry` + `exact_node: false -> true`!
    let mut reg_old = bundled_registry().unwrap();
    let mut reg_new = bundled_registry().unwrap();

    let grid_v1 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "m2-grid"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "M2G:2026"
arxiv = "2601.88888"
[[process]]
id = "sig_a"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "M2G:2026"
unit = "pb"
axes = [{ name = "m", unit = "GeV", scale = "linear" }]
interp = "linear"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m", "xsec", "scale_down", "scale_up"]
points = [
  [100.0, 10.0, 5.0, 5.0],
  [200.0, 40.0, 5.0, 5.0],
]
[[process]]
id = "sig_b"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "M2G:2026"
unit = "pb"
value = 25.0
"#,
        |_| None,
    )
    .unwrap();
    // Edition v2 adds exact node `m = 150.0` (22.0 pb) -> flips `exact_node` from `false` to `true`!
    let grid_v2 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "m2-grid"
edition = "2026.02"
license = "CC0-1.0"
[[source]]
key = "M2G:2026"
arxiv = "2601.88888"
[[process]]
id = "sig_a"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "M2G:2026"
unit = "pb"
axes = [{ name = "m", unit = "GeV", scale = "linear" }]
interp = "linear"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m", "xsec", "scale_down", "scale_up"]
points = [
  [100.0, 10.0, 5.0, 5.0],
  [150.0, 22.0, 5.0, 5.0],
  [200.0, 40.0, 5.0, 5.0],
]
[[process]]
id = "sig_b"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "M2G:2026"
unit = "pb"
value = 25.0
"#,
        |_| None,
    )
    .unwrap();
    reg_old.mount(grid_v1).unwrap();
    reg_new.mount(grid_v2).unwrap();

    let m_old = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NoDS_Changed"
process = "lhc-top:ttbar"
filter_eff = 0.5
[[sample]]
name = "NoDS_Same"
process = "lhc-top:ttbar"
[[sample]]
name = "Reanchor_NoneToSome"
dataset = "/Reanchor1/NANOAODSIM"
generator = { xsec_pb = 900.0, source = "gen", matching = "none" }
[[sample]]
name = "Reanchor_SomeToNone"
dataset = "/Reanchor2/NANOAODSIM"
process = "lhc-top:ttbar"
generator = { xsec_pb = 900.0, source = "gen", matching = "none" }
[[sample]]
name = "ExactNodeFlip"
dataset = "/ExactFlip/NANOAODSIM"
process = "m2-grid@2026.01:sig_a"
params = { m = 150.0 }
[[sample]]
name = "SlugSwap"
dataset = "/SlugSwap/NANOAODSIM"
process = "m2-grid@2026.01:sig_a"
params = { m = 100.0 }
[[sample]]
name = "ParamShift"
dataset = "/ParamShift/NANOAODSIM"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.0 }
"#,
    )
    .unwrap();
    let m_new = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NoDS_Changed"
process = "lhc-top:ttbar"
filter_eff = 0.6
[[sample]]
name = "NoDS_Same"
process = "lhc-top:ttbar"
[[sample]]
name = "Reanchor_NoneToSome"
dataset = "/Reanchor1/NANOAODSIM"
process = "lhc-top:ttbar"
generator = { xsec_pb = 900.0, source = "gen", matching = "none" }
[[sample]]
name = "Reanchor_SomeToNone"
dataset = "/Reanchor2/NANOAODSIM"
generator = { xsec_pb = 900.0, source = "gen", matching = "none" }
[[sample]]
name = "ExactNodeFlip"
dataset = "/ExactFlip/NANOAODSIM"
process = "m2-grid@2026.02:sig_a"
params = { m = 150.0 }
[[sample]]
name = "SlugSwap"
dataset = "/SlugSwap/NANOAODSIM"
process = "m2-grid@2026.02:sig_b"
[[sample]]
name = "ParamShift"
dataset = "/ParamShift/NANOAODSIM"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
"#,
    )
    .unwrap();
    let l_old = build_lock(&m_old, &reg_old, LockOptions::new())
        .unwrap()
        .lock;
    let l_new = build_lock(&m_new, &reg_new, LockOptions::new())
        .unwrap()
        .lock;
    assert!(!l_old.payload.samples["ExactNodeFlip"].exact_node);
    assert!(l_new.payload.samples["ExactNodeFlip"].exact_node);

    // 1. Default options (separate old/new registries):
    let default_plan = plan_reweight_with_options(
        &l_old,
        &l_new,
        Some(&reg_old),
        Some(&reg_new),
        &ReweightOptions::new(),
    )
    .unwrap();

    // `NoDS_Changed` -> blocked with IdentityUnverifiable; `NoDS_Same` -> Unchanged!
    assert!(default_plan.payload.entries["NoDS_Changed"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::IdentityUnverifiable { .. })));
    assert_eq!(
        default_plan.payload.entries["NoDS_Same"].status,
        ReweightStatus::Unchanged
    );

    // Verified-dataset `None -> Some`, `Some -> None`, and `exact_node: false -> true` are ALL Safe with notes!
    for (sname, note_needle) in [
        ("Reanchor_NoneToSome", "re-anchored process"),
        ("Reanchor_SomeToNone", "re-anchored process"),
        ("ExactNodeFlip", "exact_node"),
    ] {
        let e = &default_plan.payload.entries[sname];
        assert_eq!(
            e.status,
            ReweightStatus::Safe,
            "{sname} must be Safe: {e:?}"
        );
        assert!(
            e.notes.iter().any(|n| n.contains(note_needle)),
            "{sname}: expected note containing '{note_needle}', got {:?}",
            e.notes
        );
    }
    // Check exact analytical ratio for ExactNodeFlip: old = exp(0.5*ln(10)+0.5*ln(40)) = 20.0, new = 22.0!
    assert_rel_close(
        "ExactNodeFlip ratio 22/20",
        default_plan.payload.entries["ExactNodeFlip"]
            .scale_factor
            .unwrap(),
        22.0 / 20.0,
        1e-12,
    );

    // `SlugSwap` and `ParamShift` are blocked by default with SupportChanged!
    for sname in ["SlugSwap", "ParamShift"] {
        let e = &default_plan.payload.entries[sname];
        assert!(e.must_reskim, "{sname} must be blocked by default");
        assert!(e
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));
    }

    // 2. With explicit overrides (`trust_sample_names` + `allow_anchor_change`): ALL become Safe/Unchanged!
    let opts = ReweightOptions::new()
        .with_trust_sample_names(true)
        .with_allow_anchor_change(BTreeSet::from([
            "SlugSwap".to_string(),
            "ParamShift".to_string(),
        ]));
    let full_plan =
        plan_reweight_with_options(&l_old, &l_new, Some(&reg_old), Some(&reg_new), &opts).unwrap();
    assert!(
        !full_plan.payload.any_must_reskim,
        "expected all samples safe with explicit overrides, blocked: {:?}",
        full_plan.payload.blocked_samples
    );
    assert_eq!(
        full_plan.payload.entries["NoDS_Changed"].acknowledged,
        vec!["trust_sample_names"]
    );
    assert!(full_plan.payload.entries["SlugSwap"]
        .acknowledged
        .iter()
        .any(|a| a.starts_with("allow_anchor_change:")));
    assert!(full_plan.payload.entries["ParamShift"]
        .acknowledged
        .iter()
        .any(|a| a.starts_with("allow_anchor_change:")));
    assert_eq!(
        full_plan.payload.acknowledged,
        vec![
            "allow_anchor_change:ParamShift",
            "allow_anchor_change:SlugSwap",
            "trust_sample_names",
        ]
    );

    // 3. Canonical JSON round-trip preserves `notes` and `acknowledged`, and `format_text()` prints them!
    let json = full_plan.to_json_pretty().unwrap();
    let reparsed = ReweightPlan::from_json_str(&json).unwrap();
    assert_eq!(reparsed, full_plan);
    let txt = full_plan.format_text();
    assert!(txt.contains("Acknowledged: [allow_anchor_change:ParamShift, allow_anchor_change:SlugSwap, trust_sample_names]"), "{txt}");
    assert!(txt.contains("note: re-anchored process"), "{txt}");
    assert!(txt.contains("note: exact_node"), "{txt}");
    assert!(txt.contains("acknowledged: trust_sample_names"), "{txt}");
    assert!(txt.contains("acknowledged: allow_anchor_change:"), "{txt}");

    // 4. Same M2 + M3 checks on `plan_ledger_reweight_with_options`!
    let lm_old = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "NoDS_Changed"
sum_gen_weights = 10000.0
n_events_raw = 10000
f_neg = 0.0
[[sample]]
name = "Reanchor_NoneToSome"
sum_gen_weights = 10000.0
n_events_raw = 10000
f_neg = 0.0
[[sample]]
name = "SlugSwap"
sum_gen_weights = 10000.0
n_events_raw = 10000
f_neg = 0.0
"#,
    )
    .unwrap();
    let lm_new = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "NoDS_Changed"
sum_gen_weights = 10000.0
n_events_raw = 10000
f_neg = 0.0
[[sample]]
name = "Reanchor_NoneToSome"
sum_gen_weights = 10500.0
n_events_raw = 10000
f_neg = 0.0
[[sample]]
name = "SlugSwap"
sum_gen_weights = 10000.0
n_events_raw = 10000
f_neg = 0.0
"#,
    )
    .unwrap();
    let led_old = build_ledger(&lm_old, &l_old, Some(&reg_old), LedgerOptions::new())
        .unwrap()
        .ledger;
    let led_new = build_ledger(&lm_new, &l_new, Some(&reg_new), LedgerOptions::new())
        .unwrap()
        .ledger;

    let lplan_def = plan_ledger_reweight(&led_old, &led_new).unwrap();
    assert!(lplan_def.payload.entries["NoDS_Changed"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::IdentityUnverifiable { .. })));
    assert!(lplan_def.payload.entries["Reanchor_NoneToSome"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SumGenWeightsChanged { .. })));
    assert!(lplan_def.payload.entries["SlugSwap"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));

    let lplan_ok = plan_ledger_reweight_with_options(
        &led_old,
        &led_new,
        &ReweightOptions::new()
            .with_trust_sample_names(true)
            .with_allow_sumw_change(true)
            .with_allow_anchor_change(BTreeSet::from(["SlugSwap".to_string()])),
    )
    .unwrap();
    assert!(!lplan_ok.payload.any_must_reskim);
    assert!(lplan_ok.payload.entries["Reanchor_NoneToSome"]
        .notes
        .iter()
        .any(|n| n.contains("re-anchored process")));
    assert_eq!(
        lplan_ok.payload.acknowledged,
        vec![
            "allow_anchor_change:SlugSwap",
            "allow_sumw_change",
            "trust_sample_names",
        ]
    );
}

#[test]
fn m11_resealed_inconsistent_ledger_rejected_at_load() {
    let mut reg = bundled_registry().unwrap();
    let signed_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "m11-signed"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "M11S:2026"
arxiv = "2601.91111"
[[process]]
id = "neg_int"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "M11S:2026"
unit = "pb"
signed = true
value = -2.5
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(signed_pack).unwrap();

    let am = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT"
process = "lhc-top:ttbar"
[[sample]]
name = "NegAbs"
process = "m11-signed:neg_int"
"#,
    )
    .unwrap();
    let lock = build_lock(&am, &reg, LockOptions::new()).unwrap().lock;
    let lm = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "TT"
sum_gen_weights = 10000.0
n_events_raw = 10000
f_neg = 0.0
[[sample]]
name = "NegAbs"
sum_gen_weights = 10000.0
n_events_raw = 10000
f_neg = 0.0
signed_norm_policy = "absolute_magnitude"
"#,
    )
    .unwrap();
    let ledger = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let ok_json = ledger.to_canonical_json().unwrap();
    assert_eq!(NormLedger::from_json_str(&ok_json).unwrap(), ledger);

    // 1. Forged `expected_yield` (off by 1%) resealed -> MUST fail `from_json_str`!
    let mut bad_yield = ledger.payload.clone();
    bad_yield.samples.get_mut("TT").unwrap().expected_yield *= 1.01;
    bad_yield.total_expected_yield = bad_yield.samples.values().map(|s| s.expected_yield).sum();
    let forged_yield_json = NormLedger::from_payload(bad_yield)
        .unwrap()
        .to_canonical_json()
        .unwrap();
    assert!(matches!(
        NormLedger::from_json_str(&forged_yield_json),
        Err(XsecError::InvalidLedger(_))
    ));

    // 2. Forged `lumi_weight` (off by 1%) resealed -> MUST fail `from_json_str`!
    let mut bad_weight = ledger.payload.clone();
    let old_w = bad_weight.samples["TT"].lumi_weight.weight();
    bad_weight.samples.get_mut("TT").unwrap().lumi_weight = LumiWeight::new(old_w * 1.01).unwrap();
    let forged_weight_json = NormLedger::from_payload(bad_weight)
        .unwrap()
        .to_canonical_json()
        .unwrap();
    assert!(matches!(
        NormLedger::from_json_str(&forged_weight_json),
        Err(XsecError::InvalidLedger(_))
    ));

    // 3. Forged `total_expected_yield` resealed -> MUST fail `from_json_str`!
    let mut bad_total = ledger.payload.clone();
    bad_total.total_expected_yield *= 1.05;
    let forged_total_json = NormLedger::from_payload(bad_total)
        .unwrap()
        .to_canonical_json()
        .unwrap();
    assert!(matches!(
        NormLedger::from_json_str(&forged_total_json),
        Err(XsecError::InvalidLedger(_))
    ));

    // 4. Forged negative `expected_yield` under `AbsoluteMagnitude` resealed -> MUST fail `from_json_str`!
    let mut bad_abs = ledger.payload.clone();
    bad_abs.samples.get_mut("NegAbs").unwrap().expected_yield *= -1.0;
    bad_abs.total_expected_yield = bad_abs.samples.values().map(|s| s.expected_yield).sum();
    let forged_abs_json = NormLedger::from_payload(bad_abs)
        .unwrap()
        .to_canonical_json()
        .unwrap();
    assert!(matches!(
        NormLedger::from_json_str(&forged_abs_json),
        Err(XsecError::InvalidLedger(_))
    ));
}

// ============================================================================
// v0.3.0 Core Engine Tests: sum_gen_weights_sq, MC-stat, input_digest,
// MatchMode::Dataset & Dual-Registry explain_sample_with_registries
// ============================================================================

#[test]
fn v03_ledger_sum_w2_mc_stat_tamper_rejection_and_explain_mc_stat() {
    use hep_xsec::compute_input_digest;

    let (reg, lock) = build_run3_multi_era_lock();

    let digest_tt22 = compute_input_digest(&["sim://run3/tt_22/a.root", "sim://run3/tt_22/b.root"]);
    let digest_tt22ee = compute_input_digest(&["sim://run3/tt_22ee/a.root"]);

    // 1. All samples provide `sum_gen_weights_sq`:
    //    - `TT_22` omits explicit `n_eff` -> populated from `(sum_w)^2 / sum_w2`!
    //    - `TT_22EE` provides matching explicit `n_eff` within `1e-6`!
    //    - `total_mc_stat_yield` equals `sqrt(sum_s mc_stat_yield_s^2)`!
    let sumw_a = 24_800_000.0_f64;
    let sumw2_a = 30_000_000.0_f64; // N_eff = 24.8e6^2 / 30e6 = 20_501_333.333... <= 35e6
    let neff_a = (sumw_a * sumw_a) / sumw2_a;

    let sumw_b = 81_200_000.0_f64;
    let sumw2_b = 100_000_000.0_f64; // N_eff = 65_934_400 <= 115e6
    let neff_b = (sumw_b * sumw_b) / sumw2_b;

    let m_all = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"

[eras.Summer22]
lumi = 7.9804
unit = "inv_fb"

[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"

[[sample]]
name = "TT_22"
sum_gen_weights = {sumw_a}
sum_gen_weights_sq = {sumw2_a}
n_events_raw = 35000000
f_neg = 0.145
input_digest = "{digest_tt22}"

[[sample]]
name = "TT_22EE"
sum_gen_weights = {sumw_b}
sum_gen_weights_sq = {sumw2_b}
n_eff = {neff_b}
n_events_raw = 115000000
f_neg = 0.147
input_digest = "{digest_tt22ee}"
"#,
        lock.lock_sha256
    ))
    .unwrap();

    let res_all = build_ledger(&m_all, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert_eq!(res_all.lint_report.denied_count(), 0);
    let led_all = &res_all.ledger;

    let sa = &led_all.payload.samples["TT_22"];
    let sb = &led_all.payload.samples["TT_22EE"];
    assert_rel_close("TT_22 auto n_eff", sa.n_eff.unwrap(), neff_a, 1e-12);
    assert_rel_close(
        "TT_22 mc_stat_yield vs |w|*sqrt(sum_w2)",
        sa.mc_stat_yield.unwrap(),
        sa.lumi_weight.weight().abs() * sumw2_a.sqrt(),
        1e-12,
    );
    assert_rel_close(
        "TT_22 mc_stat_yield vs |Y|/sqrt(N_eff)",
        sa.mc_stat_yield.unwrap(),
        sa.expected_yield.abs() / neff_a.sqrt(),
        1e-12,
    );
    assert_rel_close(
        "TT_22 mc_stat_rel",
        sa.mc_stat_rel.unwrap(),
        sumw2_a.sqrt() / sumw_a.abs(),
        1e-12,
    );
    assert_eq!(sa.input_digest.as_deref(), Some(digest_tt22.as_str()));

    let expected_tot_stat =
        (sa.mc_stat_yield.unwrap().powi(2) + sb.mc_stat_yield.unwrap().powi(2)).sqrt();
    assert_rel_close(
        "total_mc_stat_yield",
        led_all.payload.total_mc_stat_yield.unwrap(),
        expected_tot_stat,
        1e-12,
    );

    // JSON round-trip passes strict `validate_ledger_semantics`.
    let canon = led_all.to_canonical_json().unwrap();
    assert_eq!(NormLedger::from_json_str(&canon).unwrap(), *led_all);

    // 2. Partial `sum_gen_weights_sq` -> `total_mc_stat_yield` MUST be `None`!
    let m_partial = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22]
lumi = 7.9804
[eras.Summer22EE]
lumi = 26.6717
[[sample]]
name = "TT_22"
sum_gen_weights = {sumw_a}
sum_gen_weights_sq = {sumw2_a}
n_events_raw = 35000000
[[sample]]
name = "TT_22EE"
sum_gen_weights = {sumw_b}
n_events_raw = 115000000
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let res_partial = build_ledger(&m_partial, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert!(res_partial.ledger.payload.samples["TT_22"]
        .mc_stat_yield
        .is_some());
    assert!(res_partial.ledger.payload.samples["TT_22EE"]
        .mc_stat_yield
        .is_none());
    assert!(res_partial.ledger.payload.total_mc_stat_yield.is_none());
    assert!(NormLedger::from_json_str(&res_partial.ledger.to_canonical_json().unwrap()).is_ok());

    // 3. Automatic `XS021` via derived `computed_n_eff` when `n_eff` wasn't explicitly passed!
    //    `sum_gen_weights == n_events_raw == 10000`, `sum_gen_weights_sq = 20000` -> `N_eff = 5000 < 10000`!
    let m_xs021_auto = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22]
lumi = 7.9804
[[sample]]
name = "TT_22"
sum_gen_weights = 10000.0
sum_gen_weights_sq = 20000.0
n_events_raw = 10000
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let res_xs021 = build_ledger(&m_xs021_auto, &lock, Some(&reg), LedgerOptions::new()).unwrap();
    assert!(res_xs021
        .lint_report
        .has_rule(LintRule::NonUniformWeightSumEqualsRaw));
    assert_rel_close(
        "XS021 auto n_eff",
        res_xs021.ledger.payload.samples["TT_22"].n_eff.unwrap(),
        5000.0,
        1e-12,
    );

    // 4. Hard manifest validation rejections:
    //    - `sum_gen_weights_sq <= 0` / NaN
    //    - Cauchy-Schwarz violation (`sum_w^2 / sum_w2 > n_events_raw * (1 + 1e-9)`)
    //    - Inconsistent `n_eff` vs `sum_gen_weights_sq` (`rel_diff > 1e-6`)
    //    - Malformed `input_digest`
    for (label, bad_toml) in [
        (
            "zero sum_gen_weights_sq",
            r#"
schema = "xsec-ledger/0"
lumi = 10.0
[[sample]]
name = "TT_22"
sum_gen_weights = 1000.0
sum_gen_weights_sq = 0.0
n_events_raw = 1000
"#,
        ),
        (
            "negative sum_gen_weights_sq",
            r#"
schema = "xsec-ledger/0"
lumi = 10.0
[[sample]]
name = "TT_22"
sum_gen_weights = 1000.0
sum_gen_weights_sq = -10.0
n_events_raw = 1000
"#,
        ),
        (
            "Cauchy-Schwarz violation via sum_gen_weights_sq",
            r#"
schema = "xsec-ledger/0"
lumi = 10.0
[[sample]]
name = "TT_22"
sum_gen_weights = 1000.0
sum_gen_weights_sq = 500.0
n_events_raw = 1000
"#,
        ),
        (
            "inconsistent n_eff vs sum_gen_weights_sq (> 1e-6)",
            r#"
schema = "xsec-ledger/0"
lumi = 10.0
[[sample]]
name = "TT_22"
sum_gen_weights = 1000.0
sum_gen_weights_sq = 2000.0
n_eff = 500.01
n_events_raw = 1000
"#,
        ),
        (
            "bad input_digest (short)",
            r#"
schema = "xsec-ledger/0"
lumi = 10.0
[[sample]]
name = "TT_22"
sum_gen_weights = 1000.0
n_events_raw = 1000
input_digest = "deadbeef"
"#,
        ),
        (
            "bad input_digest (uppercase)",
            r#"
schema = "xsec-ledger/0"
lumi = 10.0
[[sample]]
name = "TT_22"
sum_gen_weights = 1000.0
n_events_raw = 1000
input_digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
        ),
    ] {
        let err = LedgerManifest::from_toml_str(bad_toml).unwrap_err();
        assert!(
            matches!(err, XsecError::InvalidLedger(_)),
            "case '{label}' must fail with InvalidLedger, got {err:?}"
        );
    }

    // 5. Resealed load-time tamper rejection in `NormLedger::from_json_str`:
    let reseal_must_fail = |label: &str, payload: hep_xsec::NormLedgerPayload| {
        let json = NormLedger::from_payload(payload)
            .unwrap()
            .to_canonical_json()
            .unwrap();
        let err = NormLedger::from_json_str(&json).unwrap_err();
        assert!(
            matches!(err, XsecError::InvalidLedger(_)),
            "tamper '{label}' must fail with InvalidLedger, got {err:?}"
        );
    };

    // (a) Forged `mc_stat_yield`
    let mut p_bad_sy = led_all.payload.clone();
    p_bad_sy.samples.get_mut("TT_22").unwrap().mc_stat_yield =
        Some(sa.mc_stat_yield.unwrap() * 1.01);
    reseal_must_fail("forged mc_stat_yield", p_bad_sy);

    // (b) Forged `mc_stat_rel`
    let mut p_bad_sr = led_all.payload.clone();
    p_bad_sr.samples.get_mut("TT_22").unwrap().mc_stat_rel = Some(sa.mc_stat_rel.unwrap() * 1.01);
    reseal_must_fail("forged mc_stat_rel", p_bad_sr);

    // (c) Forged `total_mc_stat_yield` (wrong value)
    let mut p_bad_tot = led_all.payload.clone();
    p_bad_tot.total_mc_stat_yield = Some(expected_tot_stat * 1.05);
    reseal_must_fail("forged total_mc_stat_yield", p_bad_tot);

    // (d) Missing `total_mc_stat_yield` when all samples have it
    let mut p_miss_tot = led_all.payload.clone();
    p_miss_tot.total_mc_stat_yield = None;
    reseal_must_fail("missing total_mc_stat_yield", p_miss_tot);

    // (e) Spurious `total_mc_stat_yield` when a sample lacks `sum_gen_weights_sq`
    let mut p_spur_tot = res_partial.ledger.payload.clone();
    p_spur_tot.total_mc_stat_yield = Some(123.45);
    reseal_must_fail("spurious total_mc_stat_yield on partial ledger", p_spur_tot);

    // (f) Fabricated `mc_stat_yield` when `sum_gen_weights_sq` is `None`
    let mut p_fab_sy = res_partial.ledger.payload.clone();
    p_fab_sy.samples.get_mut("TT_22EE").unwrap().mc_stat_yield = Some(42.0);
    reseal_must_fail("fabricated mc_stat_yield without sum_w2", p_fab_sy);

    // (g) Forged invalid `input_digest`
    let mut p_bad_dig = led_all.payload.clone();
    p_bad_dig.samples.get_mut("TT_22").unwrap().input_digest = Some("not-a-sha256".to_string());
    reseal_must_fail("forged invalid input_digest", p_bad_dig);

    // 6. `explain_mc_stat` traces primary papers with `lock` + `registry` and recomputes bit-closely!
    let rep_full = led_all
        .explain_mc_stat("TT_22", Some(&lock), Some(&reg))
        .unwrap();
    assert_recomputes_exact("explain_mc_stat with lock+reg", &rep_full);
    assert_rel_close(
        "explain_mc_stat value",
        rep_full.value,
        sa.mc_stat_yield.unwrap(),
        1e-12,
    );
    let txt_full = rep_full.render_text();
    assert!(txt_full.contains("Czakon:2013goa"));
    assert!(txt_full.contains("PDG:2024"));
    assert!(txt_full.contains("N_eff = (sum_w)^2 / sum_w2"));
    assert_latex_clean(
        "explain_mc_stat with lock+reg LaTeX",
        &rep_full.render_latex(),
    );

    // Without lock: still recomputes exact `|w_lumi| * sqrt(sum_w2)` with `N_eff` note.
    let rep_offline = led_all.explain_mc_stat("TT_22", None, None).unwrap();
    assert_recomputes_exact("explain_mc_stat offline", &rep_offline);
    assert!(rep_offline
        .render_text()
        .contains("N_eff = (sum_w)^2 / sum_w2"));
    assert_latex_clean("explain_mc_stat offline LaTeX", &rep_offline.render_latex());

    // Sample lacking `sum_gen_weights_sq` fails cleanly.
    assert!(matches!(
        res_partial.ledger.explain_mc_stat("TT_22EE", None, None),
        Err(XsecError::InvalidLedger(_))
    ));
}

#[test]
fn v03_input_digest_smart_reweighting_match_mode_dataset_and_dual_registry_explain() {
    use hep_xsec::{compute_input_digest, diff_locks_with_options, MatchMode, PackRegistry};

    // 1. `compute_input_digest`: 64 lowercase hex, order-invariant, multiplicity-sensitive, framing-safe!
    let d1 = compute_input_digest(&["file_b.root", "file_a.root"]);
    let d2 = compute_input_digest(&["file_a.root", "file_b.root"]);
    let d_dup = compute_input_digest(&["file_a.root", "file_a.root", "file_b.root"]);
    let d_frame1 = compute_input_digest(&["ab", "c"]);
    let d_frame2 = compute_input_digest(&["a", "bc"]);
    assert_eq!(d1.len(), 64);
    assert!(d1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(d1, d2, "compute_input_digest must be order-invariant");
    assert_ne!(d1, d_dup, "compute_input_digest must preserve multiplicity");
    assert_ne!(
        d_frame1, d_frame2,
        "compute_input_digest must length-frame items against concatenation collisions"
    );

    // 2. Dual registries (`old_reg` has `demo@v1`, `new_reg` has `demo@v2` — neither has the other!)
    //    with off-node linear 1D grids + dataset-matched alias rename!
    let pack_v1 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "dual-demo"
edition = "v1"
license = "CC-BY-4.0"

[[source]]
key = "DualOld:2024"
doi = "10.1000/dual.v1"
kind = "paper"

[[process]]
id = "sig"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "DualOld:2024"
origin = { kind = "transcribed", locator = "Table 1 (v1)", printed = "grid" }
symbol = '\sigma_{\mathrm{v1}}'
unit = "pb"
axes = [{ name = "m_x", unit = "GeV", scale = "linear" }]
interp = "linear"
columns = ["m_x", "xsec"]
points = [[100.0, 10.0], [200.0, 4.0]]

[[process]]
id = "alt"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "DualOld:2024"
origin = { kind = "transcribed", locator = "Table 2 (v1)", printed = "20.0 pb" }
symbol = '\sigma_{\mathrm{alt,v1}}'
unit = "pb"
value = 20.0
"#,
        |_| None,
    )
    .unwrap();

    let pack_v2 = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "dual-demo"
edition = "v2"
license = "CC-BY-4.0"

[[source]]
key = "DualNew:2026"
doi = "10.1000/dual.v2"
kind = "paper"

[[process]]
id = "sig"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "n3lo", label = "N3LO" }
source = "DualNew:2026"
origin = { kind = "transcribed", locator = "Table 1 (v2)", printed = "grid" }
symbol = '\sigma_{\mathrm{v2}}'
unit = "pb"
axes = [{ name = "m_x", unit = "GeV", scale = "linear" }]
interp = "linear"
columns = ["m_x", "xsec"]
points = [[100.0, 12.0], [200.0, 4.8]]

[[process]]
id = "alt2"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "n3lo", label = "N3LO" }
source = "DualNew:2026"
origin = { kind = "transcribed", locator = "Table 2 (v2)", printed = "25.0 pb" }
symbol = '\sigma_{\mathrm{alt2,v2}}'
unit = "pb"
value = 25.0
"#,
        |_| None,
    )
    .unwrap();

    let mut old_reg = PackRegistry::new();
    old_reg.mount(pack_v1).unwrap();
    let mut new_reg = PackRegistry::new();
    new_reg.mount(pack_v2).unwrap();

    let m_old = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "Sig_22_Old"
dataset = "/Sig_M150/NANOAODSIM"
campaign = "Summer22"
process = "dual-demo:sig"
params = { m_x = 150.0 }
generator = { xsec_pb = 6.3, source = "gen", matching = "none" }

[[sample]]
name = "Sig_22EE_Old"
dataset = "/Sig_M150/NANOAODSIM"
campaign = "Summer22EE"
process = "dual-demo:sig"
params = { m_x = 150.0 }
generator = { xsec_pb = 6.3, source = "gen", matching = "none" }

[[sample]]
name = "Alt_Old"
dataset = "/Alt/NANOAODSIM"
campaign = "Summer22"
process = "dual-demo:alt"
generator = { xsec_pb = 20.0, source = "gen", matching = "none" }
"#,
    )
    .unwrap();

    let m_new = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "Sig_22_New"
dataset = "/Sig_M150/NANOAODSIM"
campaign = "Summer22"
process = "dual-demo:sig"
params = { m_x = 150.0 }
generator = { xsec_pb = 7.6, source = "gen", matching = "none" }

[[sample]]
name = "Sig_22EE_New"
dataset = "/Sig_M150/NANOAODSIM"
campaign = "Summer22EE"
process = "dual-demo:sig"
params = { m_x = 150.0 }
generator = { xsec_pb = 7.6, source = "gen", matching = "none" }

[[sample]]
name = "Alt_New"
dataset = "/Alt/NANOAODSIM"
campaign = "Summer22"
process = "dual-demo:alt2"
generator = { xsec_pb = 25.0, source = "gen", matching = "none" }
"#,
    )
    .unwrap();

    let old_lock = build_lock(&m_old, &old_reg, LockOptions::new())
        .unwrap()
        .lock;
    let new_lock = build_lock(&m_new, &new_reg, LockOptions::new())
        .unwrap()
        .lock;

    // Diff with `MatchMode::Dataset` pairs multi-campaign renamed samples cleanly!
    let diff = diff_locks_with_options(&old_lock, &new_lock, MatchMode::Dataset).unwrap();
    assert_eq!(diff.samples.len(), 3);
    assert!(diff
        .format(hep_xsec::diff::DiffFormat::Text)
        .unwrap()
        .contains("Sig_22_Old -> Sig_22_New"));
    assert!(diff
        .format(hep_xsec::diff::DiffFormat::Markdown)
        .unwrap()
        .contains("`Sig_22EE_Old -> Sig_22EE_New`"));

    // Lock reweight with `MatchMode::Dataset` + `allow_anchor_change` matching `Alt_Old` (the OLD alias!):
    let rw_opts = ReweightOptions::new()
        .with_match_by(MatchMode::Dataset)
        .with_allow_anchor_change(BTreeSet::from(["Alt_Old".to_string()]));
    let plan = plan_reweight_with_options(
        &old_lock,
        &new_lock,
        Some(&old_reg),
        Some(&new_reg),
        &rw_opts,
    )
    .unwrap();
    assert!(!plan.payload.any_must_reskim);

    let e_sig22 = &plan.payload.entries["Sig_22_New"];
    assert_eq!(e_sig22.status, ReweightStatus::Safe);
    assert_eq!(e_sig22.old_name.as_deref(), Some("Sig_22_Old"));
    assert_rel_close(
        "Sig_22 ratio (1.2x)",
        e_sig22.scale_factor.unwrap(),
        1.2,
        1e-12,
    );
    assert!(e_sig22
        .notes
        .iter()
        .any(|n| n.contains("Sig_22_Old") && n.contains("Sig_22_New")));

    let e_alt = &plan.payload.entries["Alt_New"];
    assert_eq!(e_alt.status, ReweightStatus::Safe);
    assert_eq!(e_alt.old_name.as_deref(), Some("Alt_Old"));
    assert_rel_close(
        "Alt ratio (25/20 = 1.25)",
        e_alt.scale_factor.unwrap(),
        1.25,
        1e-12,
    );

    let txt = plan.format_text();
    assert!(txt.contains("Sig_22_New (renamed from Sig_22_Old)"));
    assert!(txt.contains("Alt_New (renamed from Alt_Old)"));

    // JSON round-trip verifies `old_name`, and forged blank `old_name` is rejected!
    let json = plan.to_canonical_json().unwrap();
    assert_eq!(ReweightPlan::from_json_str(&json).unwrap(), plan);
    let mut bad_old_name = plan.payload.clone();
    bad_old_name.entries.get_mut("Alt_New").unwrap().old_name = Some("   ".to_string());
    assert!(matches!(
        ReweightPlan::from_payload(bad_old_name),
        Err(XsecError::InvalidReweightPlan(_))
    ));

    // Dual-registry `explain_sample_with_registries` handles BOTH separate registries AND alias rename!
    let rep_dual = plan
        .explain_sample_with_registries(
            "Sig_22_New",
            Some(&old_lock),
            Some(&new_lock),
            Some(&old_reg),
            Some(&new_reg),
        )
        .unwrap();
    assert_recomputes_exact("dual-registry off-node renamed explain", &rep_dual);
    assert_rel_close("dual-registry explain value", rep_dual.value, 1.2, 1e-12);
    let rep_txt = rep_dual.render_text();
    assert!(rep_txt.contains("DualOld:2024"));
    assert!(rep_txt.contains("DualNew:2026"));
    assert!(rep_txt.contains("dual-demo@v1"));
    assert!(rep_txt.contains("dual-demo@v2"));
    assert_latex_clean("dual-registry explain LaTeX", &rep_dual.render_latex());

    // Passing wrong `old_registry` (new_reg instead of old_reg) MUST fail pack verification!
    assert!(matches!(
        plan.explain_sample_with_registries(
            "Sig_22_New",
            Some(&old_lock),
            Some(&new_lock),
            Some(&new_reg),
            Some(&new_reg),
        ),
        Err(XsecError::InvalidLock(_))
    ));

    // 3. `input_digest` smart ledger reweighting + `MatchMode::Dataset` on ledgers!
    let dig_same = compute_input_digest(&["part1.root", "part2.root"]);
    let dig_diff = compute_input_digest(&["part1.root", "part2.root", "part3.root"]);

    let led_m_old = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22]
lumi = 8.0
[eras.Summer22EE]
lumi = 26.0

[[sample]]
name = "Sig_22_Old"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
input_digest = "{dig_same}"

[[sample]]
name = "Sig_22EE_Old"
sum_gen_weights = 2000000.0
n_events_raw = 2000000
input_digest = "{dig_same}"

[[sample]]
name = "Alt_Old"
sum_gen_weights = 500000.0
n_events_raw = 1000000
"#
    ))
    .unwrap();

    let led_m_new = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22]
lumi = 8.0
[eras.Summer22EE]
lumi = 26.0

[[sample]]
name = "Sig_22_New"
sum_gen_weights = 500000.0
n_events_raw = 1000000
input_digest = "{dig_same}"

[[sample]]
name = "Sig_22EE_New"
sum_gen_weights = 2000000.0
n_events_raw = 2000000
input_digest = "{dig_diff}"

[[sample]]
name = "Alt_New"
sum_gen_weights = 600000.0
n_events_raw = 1000000
"#
    ))
    .unwrap();

    let led_old = build_ledger(&led_m_old, &old_lock, Some(&old_reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let led_new = build_ledger(&led_m_new, &new_lock, Some(&new_reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // Without `allow_sumw_change`:
    // - `Sig_22_New`: matching `input_digest` + same `n_events_raw` + changed `sum_gen_weights` -> SAFE automatically!
    //   Expected ratio = (sigma_new / sigma_old) * (sumw_old / sumw_new) = 1.2 * 2.0 = 2.4!
    // - `Sig_22EE_New`: differing `input_digest` -> HARD BLOCKED (`InputDigestChanged`)!
    // - `Alt_New`: no `input_digest` + changed `sum_gen_weights` -> BLOCKED (`SumGenWeightsChanged`)!
    let lplan_default = plan_ledger_reweight_with_options(
        &led_old,
        &led_new,
        &ReweightOptions::new()
            .with_match_by(MatchMode::Dataset)
            .with_allow_anchor_change(BTreeSet::from(["Alt_New".to_string()])),
    )
    .unwrap();

    let le_sig22 = &lplan_default.payload.entries["Sig_22_New"];
    assert_eq!(le_sig22.status, ReweightStatus::Safe);
    assert_eq!(le_sig22.old_name.as_deref(), Some("Sig_22_Old"));
    assert_rel_close(
        "Sig_22 ledger ratio (1.2 * 2.0 = 2.4)",
        le_sig22.scale_factor.unwrap(),
        2.4,
        1e-12,
    );
    assert!(le_sig22
        .notes
        .iter()
        .any(|n| n == "sum_gen_weights updated with matching input_digest"));
    assert!(!le_sig22
        .acknowledged
        .contains(&"allow_sumw_change".to_string()));

    let le_sig22ee = &lplan_default.payload.entries["Sig_22EE_New"];
    assert!(le_sig22ee.must_reskim);
    assert_eq!(le_sig22ee.old_name.as_deref(), Some("Sig_22EE_Old"));
    assert!(le_sig22ee.reasons.iter().any(|r| matches!(
        r,
        ReskimReason::InputDigestChanged { old, new } if old == &dig_same && new == &dig_diff
    )));

    let le_alt_blocked = &lplan_default.payload.entries["Alt_New"];
    assert!(le_alt_blocked.must_reskim);
    assert!(le_alt_blocked
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::SumGenWeightsChanged { .. })));

    // Even WITH `allow_sumw_change = true`, `InputDigestChanged` stays HARD-BLOCKED,
    // while `Alt_New` (no digest) becomes Safe!
    let lplan_allow = plan_ledger_reweight_with_options(
        &led_old,
        &led_new,
        &ReweightOptions::new()
            .with_match_by(MatchMode::Dataset)
            .with_allow_sumw_change(true)
            .with_allow_anchor_change(BTreeSet::from(["Alt_New".to_string()])),
    )
    .unwrap();
    assert!(lplan_allow.payload.entries["Sig_22EE_New"].must_reskim);
    assert!(lplan_allow.payload.entries["Sig_22EE_New"]
        .reasons
        .iter()
        .any(|r| matches!(r, ReskimReason::InputDigestChanged { .. })));
    assert_eq!(
        lplan_allow.payload.entries["Alt_New"].status,
        ReweightStatus::Safe
    );

    // 4. Name-reuse collision under `MatchMode::Dataset` (old `X` has `/DS_old`, new `X` has `/DS_new`):
    //    Neither Removed nor Added is dropped, and `ReweightPlan::verify_hash()` passes!
    let m_reuse_old = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "X"
dataset = "/DS_old/SIM"
campaign = "Summer22"
process = "dual-demo:alt"
"#,
    )
    .unwrap();
    let m_reuse_new = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "X"
dataset = "/DS_new/SIM"
campaign = "Summer22"
process = "dual-demo:alt2"
"#,
    )
    .unwrap();
    let lock_r_old = build_lock(&m_reuse_old, &old_reg, LockOptions::new())
        .unwrap()
        .lock;
    let lock_r_new = build_lock(&m_reuse_new, &new_reg, LockOptions::new())
        .unwrap()
        .lock;
    let plan_reuse = plan_reweight_with_options(
        &lock_r_old,
        &lock_r_new,
        Some(&old_reg),
        Some(&new_reg),
        &ReweightOptions::new().with_match_by(MatchMode::Dataset),
    )
    .unwrap();
    assert_eq!(plan_reuse.payload.entries.len(), 2);
    assert!(plan_reuse.payload.any_must_reskim);
    assert!(plan_reuse.verify_hash().is_ok());

    // 5. Resealed blocked reweight entry with forged `InputDigestChanged` (non-SHA256 or identical
    //    old/new digests) MUST be rejected by `ReweightPlan::from_payload` / `from_json_str`!
    let mut bad_payload = plan_reuse.payload.clone();
    let first_entry = bad_payload.entries.values_mut().next().unwrap();
    first_entry.reasons.push(ReskimReason::InputDigestChanged {
        old: "NOT-A-SHA256".to_string(),
        new: "NOT-A-SHA256".to_string(),
    });
    assert!(matches!(
        ReweightPlan::from_payload(bad_payload),
        Err(XsecError::InvalidReweightPlan(msg)) if msg.contains("InputDigestChanged")
    ));

    let same_sha = "a".repeat(64);
    let mut same_payload = plan_reuse.payload.clone();
    same_payload
        .entries
        .values_mut()
        .next()
        .unwrap()
        .reasons
        .push(ReskimReason::InputDigestChanged {
            old: same_sha.clone(),
            new: same_sha,
        });
    assert!(matches!(
        ReweightPlan::from_payload(same_payload),
        Err(XsecError::InvalidReweightPlan(msg)) if msg.contains("InputDigestChanged")
    ));

    // 6. CLI `hep-xsec reweight` with blocked samples MUST exit with code 2 consistently across
    //    `text`, `json`, `csv`, AND `correctionlib` formats!
    let tmp_dir = std::env::temp_dir().join(format!("hep_xsec_rw_exit2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let old_lock_p = tmp_dir.join("old.lock.json");
    let new_lock_p = tmp_dir.join("new.lock.json");
    std::fs::write(&old_lock_p, lock_r_old.to_pretty_json().unwrap()).unwrap();
    std::fs::write(&new_lock_p, lock_r_new.to_pretty_json().unwrap()).unwrap();
    for fmt in ["text", "json", "csv", "correctionlib"] {
        let out_p = tmp_dir.join(format!("out.{fmt}"));
        let args = vec![
            "reweight".to_string(),
            old_lock_p.display().to_string(),
            new_lock_p.display().to_string(),
            "--match-by".to_string(),
            "dataset".to_string(),
            "--format".to_string(),
            fmt.to_string(),
            "-o".to_string(),
            out_p.display().to_string(),
        ];
        let code = hep_xsec::cli::run_cli_args(&args);
        assert_eq!(code, 2, "blocked reweight --format {fmt} should exit 2");
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn v03_ledger_load_rejects_resealed_forged_correlated_shifts_and_era_lumi() {
    let reg = bundled_registry().unwrap();
    let am = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22"
campaign = "Summer22"
process = "lhc-top@2026.12:ttbar"
[[sample]]
name = "ggF_22"
campaign = "Summer22"
process = "lhc-higgs-wg@r5-2026:ggf"
params = { m_h = 125.0 }
"#,
    )
    .unwrap();
    let lock = build_lock(&am, &reg, LockOptions::new()).unwrap().lock;
    let lm = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi_unit = "inv_fb"
[eras]
Summer22 = { lumi = 7.98, sqrt_s_tev = 13.6 }
[[sample]]
name = "TT_22"
era = "Summer22"
sum_gen_weights = 10000.0
n_events_raw = 10000
[[sample]]
name = "ggF_22"
era = "Summer22"
sum_gen_weights = 5000.0
n_events_raw = 5000
"#,
    )
    .unwrap();
    let led = build_ledger(&lm, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // 1. Forged `correlated_yield_shifts` entry value (resealed!) MUST be rejected on load.
    let mut p_corr = led.payload.clone();
    let first_tag = p_corr
        .correlated_yield_shifts
        .keys()
        .next()
        .unwrap()
        .clone();
    p_corr
        .correlated_yield_shifts
        .get_mut(&first_tag)
        .unwrap()
        .up_abs *= 0.1;
    let json_corr = NormLedger::from_payload(p_corr)
        .unwrap()
        .to_pretty_json()
        .unwrap();
    assert!(
        matches!(NormLedger::from_json_str(&json_corr), Err(XsecError::InvalidLedger(ref msg)) if msg.contains("correlated_yield_shifts")),
        "expected InvalidLedger for forged correlated_yield_shifts"
    );

    // 2. Forged `total_correlated_yield_shift` (resealed!) MUST be rejected on load.
    let mut p_tot = led.payload.clone();
    p_tot
        .total_correlated_yield_shift
        .as_mut()
        .unwrap()
        .down_rel = 0.0;
    let json_tot = NormLedger::from_payload(p_tot)
        .unwrap()
        .to_pretty_json()
        .unwrap();
    assert!(
        matches!(NormLedger::from_json_str(&json_tot), Err(XsecError::InvalidLedger(ref msg)) if msg.contains("total_correlated_yield_shift")),
        "expected InvalidLedger for forged total_correlated_yield_shift"
    );

    // 3. Forged per-sample `total_yield_shift` (resealed!) MUST be rejected on load.
    let mut p_samp = led.payload.clone();
    p_samp
        .samples
        .get_mut("TT_22")
        .unwrap()
        .total_yield_shift
        .as_mut()
        .unwrap()
        .up_rel = 0.0001;
    let json_samp = NormLedger::from_payload(p_samp)
        .unwrap()
        .to_pretty_json()
        .unwrap();
    assert!(
        matches!(NormLedger::from_json_str(&json_samp), Err(XsecError::InvalidLedger(ref msg)) if msg.contains("total_yield_shift")),
        "expected InvalidLedger for forged sample total_yield_shift"
    );

    // 4. Forged `eras_inv_pb` mismatch (resealed!) MUST be rejected on load.
    let mut p_era = led.payload.clone();
    p_era.eras_inv_pb.insert("Summer22".to_string(), 99999.0);
    let json_era = NormLedger::from_payload(p_era)
        .unwrap()
        .to_pretty_json()
        .unwrap();
    assert!(
        matches!(NormLedger::from_json_str(&json_era), Err(XsecError::InvalidLedger(ref msg)) if msg.contains("eras_inv_pb")),
        "expected InvalidLedger for forged eras_inv_pb"
    );
}
