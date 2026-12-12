#![cfg(feature = "bundled-packs")]
//! # Public `explain` & Zero-Black-Box Provenance Verification Suite (Section 7.7)
//!
//! Independently verifies every mathematical explanation, provenance locator, offline lockfile
//! self-verification, LaTeX escaping guarantee, and canonical text snapshot across:
//!
//! 1. **100% bundled source & locator completeness:** every process and BR across all 5 bundled
//!    packs carries a resolvable DOI/arXiv/URL and explicit `[origin]` (`Transcribed` locator +
//!    printed string or `Derived` op + inputs).
//! 2. **Re-evaluation self-consistency:** `ExplainReport::derivation.recompute_value()` reproduces
//!    the reported value across scalar, exact-node, off-node interpolated, `BR^2`, `[[override]]`,
//!    and generator-anchored samples.
//! 3. **Registry-free lockfile explanation:** exact samples explain completely offline without a
//!    `PackRegistry`, and off-node samples explain offline using embedded `deferred_brackets`.
//! 4. **Honest missing-locator reporting:** custom packs lacking `[origin]` explicitly report
//!    `"not recorded in pack '<id>'"` without fabricating citations or table locators.
//! 5. **`pdflatex` safety:** `ExplainReport::render_latex()` contains zero unescaped bare TeX
//!    special characters in text/tabular mode across every derivation mode.
//! 6. **Five canonical text snapshots:** scalar `ttbar`, `BR^2` `TTTo2L2Nu`, off-node `VBF` at
//!    `m_h = 125.2 GeV`, derived `pdg-br:w_to_lnu`, and `[[override]]`.

use std::collections::BTreeMap;

use hep_xsec::{
    build_lock, AnalysisManifest, EntryOrigin, ExplainReport, LockFile, LockOptions, Pack,
    PackRegistry, ProcessGrid, SqrtSGeV,
};

fn assert_recomputes_accurately(label: &str, report: &ExplainReport, rel_tol: f64) {
    let recomputed = report
        .derivation
        .recompute_value()
        .unwrap_or_else(|e| panic!("{label}: derivation.recompute_value() failed: {e}"));
    let denom = report.value.abs().max(recomputed.abs()).max(1e-30);
    let rel_diff = (recomputed - report.value).abs() / denom;
    assert!(
        rel_diff <= rel_tol,
        "{label}: recomputed {recomputed} disagrees with reported {} (rel_diff={rel_diff:.3e} > {rel_tol:.3e})",
        report.value
    );
    assert!(
        (report.check_recomputed - recomputed).abs() / denom <= 1e-12,
        "{label}: report.check_recomputed={} disagrees with recompute_value()={recomputed}",
        report.check_recomputed
    );
    if rel_tol <= 1e-12 {
        assert!(report.check_exact, "{label}: expected check_exact = true");
    }
}

/// Assert `render_latex()` contains valid balanced `\begin{align*}...\end{align*}` and
/// `\begin{tabular}...\end{tabular}` with zero unescaped bare `_`, `^`, `%`, `#` in text cells
/// and zero unescaped `_` inside `\mathrm{...}` or `\text{...}` in math mode.
fn assert_latex_has_no_bare_specials(label: &str, tex: &str) {
    assert!(
        tex.contains("\\begin{align*}") && tex.contains("\\end{align*}"),
        "{label}: missing align* environment"
    );

    // Check brace balance across the entire rendered LaTeX snippet (ignoring comment lines).
    let mut depth: i32 = 0;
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
    assert_eq!(depth, 0, "{label}: unclosed '{{' in rendered LaTeX:\n{tex}");

    // Inside `\begin{tabular}...\end{tabular}`, data rows are pure text mode: zero bare `_`, `^`, `%`, `#`!
    if let (Some(tab_start), Some(tab_end)) =
        (tex.find("\\begin{tabular}"), tex.find("\\end{tabular}"))
    {
        let tabular = &tex[tab_start..tab_end];
        for line in tabular.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.starts_with("\\toprule")
                || trimmed.starts_with("\\midrule")
                || trimmed.starts_with("\\bottomrule")
                || trimmed.is_empty()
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

    // Inside `\begin{align*}...\end{align*}`, verify `\mathrm{...}` and `\text{...}` blocks
    // contain zero bare unescaped `_` or `^`.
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

#[test]
fn every_bundled_number_has_source_and_locator() {
    let reg = hep_xsec::bundled_registry().unwrap();
    assert_eq!(reg.mounted_packs().count(), 5);

    let mut proc_checked = 0usize;
    let mut br_checked = 0usize;

    for pack in reg.mounted_packs() {
        let pack_label = format!("{}@{}", pack.id, pack.edition);

        for proc in &pack.processes {
            let src = pack.sources.get(&proc.source).unwrap_or_else(|| {
                panic!(
                    "{pack_label} process '{}' cites undeclared source '{}'",
                    proc.id, proc.source
                )
            });
            let has_ident = src.doi.as_deref().is_some_and(|s| !s.trim().is_empty())
                || src.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty())
                || src.url.as_deref().is_some_and(|s| !s.trim().is_empty());
            assert!(
                has_ident,
                "{pack_label} process '{}' source '{}' must have resolvable DOI, arXiv, or URL",
                proc.id, proc.source
            );

            assert!(
                proc.symbol.as_deref().is_some_and(|s| !s.trim().is_empty()),
                "{pack_label} process '{}' must declare non-empty LaTeX symbol",
                proc.id
            );

            match proc.origin.as_ref() {
                Some(EntryOrigin::Transcribed {
                    locator, printed, ..
                }) => {
                    assert!(
                        !locator.trim().is_empty() && !printed.trim().is_empty(),
                        "{pack_label} process '{}' transcribed origin requires non-empty locator and printed",
                        proc.id
                    );
                }
                Some(EntryOrigin::Derived { inputs, .. }) => {
                    assert!(
                        !inputs.is_empty(),
                        "{pack_label} process '{}' derived origin requires inputs",
                        proc.id
                    );
                }
                other => panic!(
                    "{pack_label} process '{}' must declare Transcribed or Derived origin, got {other:?}",
                    proc.id
                ),
            }

            // Pick a valid exact coordinate and verify `explain_process` succeeds cleanly.
            let params = match &proc.grid {
                ProcessGrid::Scalar(_) => BTreeMap::new(),
                ProcessGrid::Grid1D(g) => BTreeMap::from([(g.axis.name.clone(), g.nodes_x()[0])]),
                _ => panic!("unexpected multi-D grid in bundled pack {pack_label}"),
            };
            let pinned_id = format!("{}@{}:{}", pack.id, pack.edition, proc.id.slug);
            let rep = reg
                .explain_process(&pinned_id, proc.sqrt_s, &params)
                .unwrap();
            assert_recomputes_accurately(&pinned_id, &rep, 1e-12);
            proc_checked += 1;
        }

        for br in &pack.branching_ratios {
            let src = pack.sources.get(&br.source).unwrap_or_else(|| {
                panic!(
                    "{pack_label} BR '{}' cites undeclared source '{}'",
                    br.id, br.source
                )
            });
            let has_ident = src.doi.as_deref().is_some_and(|s| !s.trim().is_empty())
                || src.arxiv.as_deref().is_some_and(|s| !s.trim().is_empty())
                || src.url.as_deref().is_some_and(|s| !s.trim().is_empty());
            assert!(
                has_ident,
                "{pack_label} BR '{}' source '{}' must have resolvable DOI, arXiv, or URL",
                br.id, br.source
            );

            assert!(
                br.symbol.as_deref().is_some_and(|s| !s.trim().is_empty()),
                "{pack_label} BR '{}' must declare non-empty LaTeX symbol",
                br.id
            );

            match br.origin.as_ref() {
                Some(EntryOrigin::Transcribed {
                    locator, printed, ..
                }) => {
                    assert!(
                        !locator.trim().is_empty() && !printed.trim().is_empty(),
                        "{pack_label} BR '{}' transcribed origin requires non-empty locator and printed",
                        br.id
                    );
                }
                Some(EntryOrigin::Derived { inputs, .. }) => {
                    assert!(
                        !inputs.is_empty(),
                        "{pack_label} BR '{}' derived origin requires inputs",
                        br.id
                    );
                }
                other => panic!(
                    "{pack_label} BR '{}' must declare Transcribed or Derived origin, got {other:?}",
                    br.id
                ),
            }

            let params = match &br.value {
                hep_xsec::process::BranchingRatioGrid::Scalar { .. } => BTreeMap::new(),
                hep_xsec::process::BranchingRatioGrid::Grid1D { axis, nodes_x, .. } => {
                    BTreeMap::from([(axis.name.clone(), nodes_x[0])])
                }
                _ => BTreeMap::new(),
            };
            let pinned_id = format!("{}@{}:{}", pack.id, pack.edition, br.id.slug);
            let rep = reg.explain_br(&pinned_id, &params).unwrap();
            assert_recomputes_accurately(&pinned_id, &rep, 1e-12);
            br_checked += 1;
        }
    }

    assert_eq!(proc_checked, 39);
    assert_eq!(br_checked, 37);
}

#[test]
fn explain_equation_reevaluates_to_reported_value() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();

    // 1. Scalar ttbar
    let rep_tt = reg
        .explain_process("lhc-top:ttbar", e13p6, &BTreeMap::new())
        .unwrap();
    assert_recomputes_accurately("scalar ttbar", &rep_tt, 1e-12);
    assert_eq!(rep_tt.value, 923.6);

    // 2. Exact-node ggF (13.6 TeV, m_h = 125.09)
    let rep_ggf = reg
        .explain_process(
            "lhc-higgs-wg:ggf",
            e13p6,
            &BTreeMap::from([("m_h".into(), 125.09)]),
        )
        .unwrap();
    assert_recomputes_accurately("exact-node ggF", &rep_ggf, 1e-12);
    assert_eq!(rep_ggf.value, 52.17);

    // 3. Off-node VBF at m_h = 125.2 GeV (13.6 TeV Interim-2024 off-node) and 13.0 TeV YR4 (125.15 GeV)
    let rep_vbf_13 = reg
        .explain_process(
            "lhc-higgs-wg:vbf",
            e13,
            &BTreeMap::from([("m_h".into(), 125.15)]),
        )
        .unwrap();
    assert_recomputes_accurately("off-node VBF 13 TeV", &rep_vbf_13, 1e-12);
    let rep_vbf_13p6 = reg
        .explain_process(
            "lhc-higgs-wg:vbf",
            e13p6,
            &BTreeMap::from([("m_h".into(), 125.2)]),
        )
        .unwrap();
    assert_recomputes_accurately("off-node VBF 13.6 TeV", &rep_vbf_13p6, 1e-12);

    // 4, 5, 6. Locked samples: BR^2 dilepton ttbar, [[override]], and generator-anchored sample!
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTTo2L2Nu"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TT_Override"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "DY_GenAnchored"
k_factor = 1.05
filter_eff = 0.80
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "fxfx", includes = ["matching"] }

[[override]]
sample = "TT_Override"
set = { xsec_pb = 100.0 }
reason = "ARC benchmark override"
source = "AN-2026-001"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let rep_br2 = lock.payload.samples["TTTo2L2Nu"]
        .explain(&lock, Some(&reg))
        .unwrap();
    assert_recomputes_accurately("BR^2 TTTo2L2Nu", &rep_br2, 1e-12);
    assert!((rep_br2.value - 923.6 * 0.3258 * 0.3258).abs() < 1e-9);

    let rep_ov = lock.payload.samples["TT_Override"]
        .explain(&lock, Some(&reg))
        .unwrap();
    assert_recomputes_accurately("override TT_Override", &rep_ov, 1e-12);
    assert_eq!(rep_ov.value, 100.0);

    let rep_gen = lock.payload.samples["DY_GenAnchored"]
        .explain(&lock, Some(&reg))
        .unwrap();
    assert_recomputes_accurately("generator-anchored DY", &rep_gen, 1e-12);
    assert!((rep_gen.value - 6077.22 * 1.05 * 0.80).abs() < 1e-9);
}

#[test]
fn explain_from_lock_needs_no_registry_for_exact_samples() {
    let mut reg = hep_xsec::bundled_registry().unwrap();
    let custom_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "private-bsm"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "PrivateBSM:2026"
arxiv = "2601.99999"
[[process]]
id = "zprime_2000"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "PrivateBSM:2026"
origin = { kind = "transcribed", locator = "Table 4, m_Zp = 2000 GeV", printed = "0.055 pb" }
symbol = '\sigma(pp \to Z^{\prime})'
unit = "pb"
value = 0.055
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(custom_pack).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ZPrime_2TeV"
process = "private-bsm:zprime_2000"
br = ["pdg-br:z_to_ll"]
generator = { xsec_pb = 0.0055, source = "genxsec", matching = "none" }

[[sample]]
name = "VBF_125p2_offnode"
sqrt_s_tev = 13.6
process = "lhc-higgs-wg:vbf"
params = { m_h = 125.2 }
generator = { xsec_pb = 4.07, source = "genxsec", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    // Detach completely via canonical JSON round-trip with ZERO registry available!
    let json = lock.to_canonical_json().unwrap();
    let reloaded = LockFile::from_json_str(&json).unwrap();

    // Exact custom-pack sample explains cleanly with `registry = None`!
    let rep_exact = reloaded.payload.samples["ZPrime_2TeV"]
        .explain(&reloaded, None)
        .unwrap();
    assert_recomputes_accurately("offline exact custom sample", &rep_exact, 1e-12);
    let txt_exact = rep_exact.render_text();
    assert!(txt_exact.contains("Table 4, m_Zp = 2000 GeV"));
    assert!(txt_exact.contains(&reloaded.lock_sha256));

    // Off-node sample ALSO explains cleanly with `registry = None` using embedded `deferred_brackets`!
    let s_off = &reloaded.payload.samples["VBF_125p2_offnode"];
    assert!(!s_off.exact_node);
    assert!(s_off.deferred_brackets.is_some());
    let rep_off = s_off.explain(&reloaded, None).unwrap();
    assert_recomputes_accurately("offline off-node VBF", &rep_off, 1e-12);
    let txt_off = rep_off.render_text();
    assert!(txt_off.contains("m_h=125.09") && txt_off.contains("m_h=125.38"));
    assert!(txt_off.contains("2402.09955"));
}

#[test]
fn explain_reports_missing_locator_without_inventing_one() {
    let custom_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "custom-no-loc"
edition = "2026.01"
license = "LicenseRef-Unspecified"
[[source]]
key = "CustomUnlocated:2026"
[[process]]
id = "my_proc"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "CustomUnlocated:2026"
unit = "pb"
value = 4.25
"#,
        |_| None,
    )
    .unwrap();
    let mut reg = PackRegistry::new();
    reg.mount(custom_pack).unwrap();

    let rep_proc = reg
        .explain_process(
            "custom-no-loc:my_proc",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &BTreeMap::new(),
        )
        .unwrap();
    let txt_proc = rep_proc.render_text();
    assert!(
        txt_proc.contains("not recorded in pack 'custom-no-loc'"),
        "missing locator must be reported explicitly without invention:\n{txt_proc}"
    );
    assert!(!txt_proc.contains("Table "));

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "UnlocatedSample"
process = "custom-no-loc:my_proc"
generator = { xsec_pb = 4.25, source = "gen", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;
    let rep_lock = lock.payload.samples["UnlocatedSample"]
        .explain(&lock, None)
        .unwrap();
    let txt_lock = rep_lock.render_text();
    assert!(
        txt_lock.contains("not recorded in pack 'custom-no-loc'"),
        "lock explain must also report missing locator honestly:\n{txt_lock}"
    );
}

#[test]
fn explain_latex_has_no_bare_tex_specials() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();

    // 1. Scalar ttbar
    let rep_tt = reg
        .explain_process("lhc-top:ttbar", e13p6, &BTreeMap::new())
        .unwrap();
    assert_latex_has_no_bare_specials("scalar ttbar", &rep_tt.render_latex());

    // 2. Off-node VBF at 13.6 TeV, m_h = 125.2 GeV
    let rep_vbf = reg
        .explain_process(
            "lhc-higgs-wg:vbf",
            e13p6,
            &BTreeMap::from([("m_h".into(), 125.2)]),
        )
        .unwrap();
    assert_latex_has_no_bare_specials("off-node VBF", &rep_vbf.render_latex());

    // 3. Derived BR
    let rep_br = reg.explain_br("pdg-br:w_to_lnu", &BTreeMap::new()).unwrap();
    assert_latex_has_no_bare_specials("derived w_to_lnu", &rep_br.render_latex());

    // 4, 5, 6. Locked samples with underscores in names: BR^2, override, generator-anchored
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTTo2L2Nu_Run3_22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSec_Analyzer", matching = "none" }

[[sample]]
name = "TT_Override_100pct"
process = "lhc-top:ttbar"
generator = { xsec_pb = 923.6, source = "GenXSec_Analyzer", matching = "none" }

[[sample]]
name = "DY_Jets_2L_FxFx"
k_factor = 1.05
generator = { xsec_pb = 6077.22, source = "CMS_XSDB_Run3", matching = "fxfx", includes = ["matching"] }

[[override]]
sample = "TT_Override_100pct"
set = { xsec_pb = 100.0 }
reason = "ARC #1 fixed 100% benchmark_value"
source = "AN_2026_001"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    for sample_name in [
        "TTTo2L2Nu_Run3_22EE",
        "TT_Override_100pct",
        "DY_Jets_2L_FxFx",
    ] {
        let rep = lock.payload.samples[sample_name]
            .explain(&lock, Some(&reg))
            .unwrap();
        assert_latex_has_no_bare_specials(sample_name, &rep.render_latex());
    }
}

#[test]
fn explain_canonical_text_snapshots_five_modes() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();

    // Snapshot 1: Scalar ttbar (13.6 TeV)
    let snap_ttbar = reg
        .explain_process("lhc-top:ttbar", e13p6, &BTreeMap::new())
        .unwrap()
        .render_text();
    let expected_ttbar = concat!(
        "lhc-top@2026.12:ttbar (13.6 TeV) = 923.6 pb\n",
        "equation: \\sigma(pp \\to t\\bar{t}) = 923.6 pb\n",
        "LaTeX: \\sigma(pp \\to t\\bar{t}) = 923.6\\,\\mathrm{pb}\n",
        "\n",
        "variable               value     origin\n",
        "---------------------  --------  ------\n",
        "lhc-top@2026.12:ttbar  923.6 pb  LHCTopWG:TtbarNNLO: LHCTopWG TtbarNNLO TWiki summary table (13.6 TeV, PDF4LHC21_40_pdfas, m_top = 172.5 GeV) (printed: 923.6 pb)\n",
        "\n",
        "uncertainty: +4.43% / -5.13% (total_rule=quadrature)\n",
        "  - m_top: +2.75% / -2.66% [corr=m_top]\n",
        "  - pdf_alphas: +2.47% / -2.47% [corr=pdf4lhc21]\n",
        "  - scale: +2.45% / -3.62% [corr=top_ttbar_scale]\n",
        "\n",
        "check: recomputed = 923.6 pb (EXACT, rel_diff=0.00e0)\n",
        "\n",
        "sources:\n",
        "  - Ball:2022hsh (kind=paper, doi:10.1088/1361-6471/ac7216, arXiv:2203.05506, license=CC-BY-4.0)\n",
        "  - Czakon:2011xx (kind=paper, doi:10.1016/j.cpc.2014.06.021, arXiv:1112.5675, license=CC-BY-4.0)\n",
        "  - Czakon:2013goa (kind=paper, doi:10.1103/PhysRevLett.110.252004, arXiv:1303.6254, license=LicenseRef-APS-Copyright)\n",
        "  - LHCTopWG:TtbarNNLO (kind=twiki, https://twiki.cern.ch/twiki/bin/view/LHCPhysics/TtbarNNLO, rev=PDF4LHC21-2022, accessed=2026-12-11, license=LicenseRef-LHCTopWG-TWiki)\n",
    );
    assert_eq!(snap_ttbar, expected_ttbar);

    // Snapshot 2: Derived PDG BR (`pdg-br:w_to_lnu`)
    let snap_br = reg
        .explain_br("pdg-br:w_to_lnu", &BTreeMap::new())
        .unwrap()
        .render_text();
    let expected_br = concat!(
        "pdg-br@2026:w_to_lnu = 0.3258\n",
        "equation: \\mathcal{B}(W^+ \\to \\ell^+ \\nu_\\ell) = 3 * \\mathcal{B}(W^+ \\to \\ell^+ \\nu_\\ell, \\text{1-flav.}) = 3 * 0.1086 = 0.3258\n",
        "LaTeX: \\mathcal{B}(W^+ \\to \\ell^+ \\nu_\\ell) = 3 \\times \\mathcal{B}(W^+ \\to \\ell^+ \\nu_\\ell, \\text{1-flav.}) = 3 \\times 0.1086 = 0.3258\n",
        "\n",
        "variable                 value   origin\n",
        "-----------------------  ------  ------\n",
        "pdg-br@2026:w_to_lnu_1f  0.1086  PDG:2024: PDG 2024 Gauge and Higgs Bosons Summary Table (W+ -> l+ nu single-flavor average; unchanged in PDG 2026) (printed: 0.1086 fraction)\n",
        "\n",
        "uncertainty: +0.83% / -0.83% (total_rule=given)\n",
        "\n",
        "check: recomputed = 0.3258 (EXACT, rel_diff=0.00e0)\n",
        "\n",
        "sources:\n",
        "  - PDG:2024 (kind=paper, doi:10.1103/PhysRevD.110.030001, https://pdg.lbl.gov/, license=CC-BY-4.0)\n",
    );
    assert_eq!(snap_br, expected_br);

    // Snapshot 3: Off-node VBF at 13.6 TeV, m_h = 125.2 GeV
    let snap_vbf = reg
        .explain_process(
            "lhc-higgs-wg:vbf",
            e13p6,
            &BTreeMap::from([("m_h".into(), 125.2)]),
        )
        .unwrap()
        .render_text();
    assert!(snap_vbf.starts_with("lhc-higgs-wg@interim-2024:vbf (13.6 TeV) = 4.071963666"));
    assert!(snap_vbf.contains(
        "equation: \\sigma(qq \\to qqH)(m_h=125.2) = exp((1 - 0.379310) * ln(4.075) + 0.379310 * ln(4.067)) [linear, linear] = 4.071963666"
    ));
    assert!(snap_vbf.contains("lhc-higgs-wg@interim-2024:vbf(m_h=125.09)  4.075 pb"));
    assert!(snap_vbf.contains("lhc-higgs-wg@interim-2024:vbf(m_h=125.38)  4.067 pb"));
    assert!(snap_vbf.contains("uncertainty: +2.22% / -2.18% (total_rule=quadrature)"));
    assert!(snap_vbf.contains("check: recomputed = 4.071963666"));
    assert!(snap_vbf.contains("(EXACT, rel_diff=0.00e0)"));
    assert!(snap_vbf.contains("LHCHWG:2024interim (kind=report, arXiv:2402.09955"));

    // Snapshots 4 & 5: Locked BR^2 `TTTo2L2Nu` and `[[override]]` sample
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTTo2L2Nu"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TT_Override"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[override]]
sample = "TT_Override"
set = { xsec_pb = 100.0 }
reason = "ARC fixed benchmark"
source = "AN-2026-001"
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let snap_br2 = lock.payload.samples["TTTo2L2Nu"]
        .explain(&lock, Some(&reg))
        .unwrap()
        .render_text();
    assert!(
        snap_br2.starts_with("TTTo2L2Nu (13.6 TeV) = 98.036113104 pb\n"),
        "unexpected BR^2 snapshot:\n{snap_br2}"
    );
    assert!(snap_br2.contains(&format!("lock_sha256: {}\n", lock.lock_sha256)));
    assert!(
        snap_br2.contains(
            "equation: lhc-top@2026.12:ttbar * (pdg-br@2026:w_to_lnu)^2 = 923.6 * 0.3258^2 = 98.036113104 pb\n"
        ),
        "unexpected BR^2 equation:\n{snap_br2}"
    );
    assert!(snap_br2.contains(
        "LaTeX: \\sigma(pp \\to t\\bar{t}) \\times (\\mathcal{B}(W^+ \\to \\ell^+ \\nu_\\ell))^{2} = 923.6 \\times 0.3258^{2} = 98.036113104\\,\\mathrm{pb}\n"
    ));
    assert!(snap_br2.contains("lhc-top@2026.12:ttbar"));
    assert!(snap_br2.contains("pdg-br@2026:w_to_lnu_1f"));
    assert!(snap_br2.contains(
        "note: pdg-br@2026:w_to_lnu^2: self-correlated BR uncertainty scaled linearly by 2x"
    ));
    assert!(snap_br2.contains("check: recomputed = 98.036113104 pb (EXACT, rel_diff=0.00e0)\n"));

    let snap_ov = lock.payload.samples["TT_Override"]
        .explain(&lock, Some(&reg))
        .unwrap()
        .render_text();
    assert!(
        snap_ov.starts_with("TT_Override (13.6 TeV) = 100 pb\n"),
        "unexpected override snapshot:\n{snap_ov}"
    );
    assert!(snap_ov.contains(&format!("lock_sha256: {}\n", lock.lock_sha256)));
    assert!(snap_ov
        .contains("equation: sigma_eff(TT_Override) = 100 pb [OVERRIDE: ARC fixed benchmark]\n"));
    assert!(snap_ov.contains("override(TT_Override)"));
    assert!(snap_ov.contains("override (AN-2026-001): ARC fixed benchmark"));
    assert!(snap_ov.contains("check: recomputed = 100 pb (EXACT, rel_diff=0.00e0)\n"));
}
