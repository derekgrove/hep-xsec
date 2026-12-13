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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use hep_xsec::export::{
    cited_keys, escape_latex, export_bibtex, export_table, export_table_resolved, LatexOptions,
    LatexRounding,
};
use hep_xsec::{
    build_lock, AnalysisManifest, Derivation, EntryOrigin, ExplainReport, InterpMethod, LockFile,
    LockOptions, LockedPackRef, Pack, PackRegistry, ProcessGrid, ProvenanceSumTerm, SqrtSGeV,
    TheoryUnc,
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
    assert_eq!(reg.mounted_packs().count(), 6);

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

    assert_eq!(proc_checked, 69);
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
            "lhc-higgs-wg@interim-2024:ggf",
            e13p6,
            &BTreeMap::from([("m_h".into(), 125.09)]),
        )
        .unwrap();
    assert_recomputes_accurately("exact-node ggF", &rep_ggf, 1e-12);
    assert_eq!(rep_ggf.value, 52.17);

    // 3. Off-node VBF at m_h = 125.2 GeV (13.6 TeV Interim-2024 off-node) and 13.0 TeV YR4 (125.15 GeV)
    let rep_vbf_13 = reg
        .explain_process(
            "lhc-higgs-wg@yr4:vbf",
            e13,
            &BTreeMap::from([("m_h".into(), 125.15)]),
        )
        .unwrap();
    assert_recomputes_accurately("off-node VBF 13 TeV", &rep_vbf_13, 1e-12);
    let rep_vbf_13p6 = reg
        .explain_process(
            "lhc-higgs-wg@interim-2024:vbf",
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
process = "lhc-higgs-wg@interim-2024:vbf"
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
            "lhc-higgs-wg@interim-2024:vbf",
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

// ============================================================================
// Phase 2 Additions (v0.2.0): Derivation::Sum, PCHIP Hermite, PDG-354,
// siunitx, Unicode escaping, and live pdflatex + bibtex compilation!
// ============================================================================

#[test]
fn sum_processes_with_provenance_wh_derivation_sum_and_correlated_scale() {
    let reg = hep_xsec::bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let mh_params = BTreeMap::from([("m_h".to_string(), 125.09)]);

    let wph = reg.lookup("lhc-higgs-wg@yr4:wph", e13, &mh_params).unwrap();
    let wmh = reg.lookup("lhc-higgs-wg@yr4:wmh", e13, &mh_params).unwrap();
    let (pack, proc_wph) = reg.resolve_process("lhc-higgs-wg@yr4:wph", e13).unwrap();
    let (_, proc_wmh) = reg.resolve_process("lhc-higgs-wg@yr4:wmh", e13).unwrap();

    let sum_res = TheoryUnc::sum_processes_with_provenance(
        &[
            ProvenanceSumTerm {
                pack_id: &pack.id,
                xsec: wph.eval.xsec,
                unc: &wph.eval.unc,
                derivation: &wph.eval.provenance,
            },
            ProvenanceSumTerm {
                pack_id: &pack.id,
                xsec: wmh.eval.xsec,
                unc: &wmh.eval.unc,
                derivation: &wmh.eval.provenance,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();

    // Must emit a verified `Derivation::Sum` with 2 terms and exact central sum.
    match &sum_res.derivation {
        Derivation::Sum { terms, value, .. } => {
            assert_eq!(terms.len(), 2);
            let expected = wph.eval.xsec.pb() + wmh.eval.xsec.pb();
            assert!((value - expected).abs() / expected < 1e-12);
        }
        other => panic!("expected Derivation::Sum, got {other:?}"),
    }
    let recomputed = sum_res.derivation.recompute_value().unwrap();
    let expected_sum = wph.eval.xsec.pb() + wmh.eval.xsec.pb();
    assert!((recomputed - expected_sum).abs() / expected_sum < 1e-12);

    // Correlated scale (`higgs_wh_scale`) and `pdf_alphas` (`pdf4lhc15`) MUST propagate LINEARLY!
    let s_wph = &wph.eval.unc.components["scale"];
    let s_wmh = &wmh.eval.unc.components["scale"];
    let exp_scale_up =
        (wph.eval.xsec.pb() * s_wph.up + wmh.eval.xsec.pb() * s_wmh.up) / expected_sum;
    let exp_scale_dn =
        (wph.eval.xsec.pb() * s_wph.down + wmh.eval.xsec.pb() * s_wmh.down) / expected_sum;
    let comb_scale = &sum_res.unc.components["scale"];
    assert_eq!(comb_scale.correlation.as_deref(), Some("higgs_wh_scale"));
    assert!(
        (comb_scale.up - exp_scale_up).abs() < 1e-12,
        "correlated scale up {} != linear {}",
        comb_scale.up,
        exp_scale_up
    );
    assert!(
        (comb_scale.down - exp_scale_dn).abs() < 1e-12,
        "correlated scale down {} != linear {}",
        comb_scale.down,
        exp_scale_dn
    );

    let mut sources = BTreeMap::new();
    for key in [&proc_wph.source, &proc_wmh.source] {
        if let Some(src) = pack.sources.get(key) {
            sources.insert(src.key.clone(), src.clone());
        }
    }
    let packs = BTreeMap::from([(
        format!("{}@{}", pack.id, pack.edition),
        LockedPackRef::new(pack.license.clone(), pack.content_sha256.clone()),
    )]);

    let report = ExplainReport::from_process_sum(
        "W+H + W-H (13 TeV, m_H = 125.09 GeV)",
        Some(13.0),
        sum_res,
        sources,
        None,
        packs,
    )
    .unwrap();
    assert_recomputes_accurately("W+H + W-H sum", &report, 1e-12);

    let txt = report.render_text();
    assert!(txt.contains("lhc-higgs-wg@yr4:wph"));
    assert!(txt.contains("lhc-higgs-wg@yr4:wmh"));
    assert!(txt.contains(" + "));
    assert!(txt.contains("higgs_wh_scale"));
    assert!(txt.contains("LHCHXSWG:2016yr4"));

    let tex = report.render_latex();
    assert_latex_has_no_bare_specials("W+H + W-H sum LaTeX", &tex);
    assert!(tex.contains(" + "));
}

#[test]
fn pchip_cubic_hermite_display_and_recompute_higgs_and_susy() {
    let mut reg = hep_xsec::bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();

    // 1. Verify bundled `lhc-higgs-wg@yr4:ggf` at off-node m_h = 125.25 GeV, then build an
    //    identical-table PCHIP pack from its exact knots to verify cubic Hermite display on ggF!
    let bundled_ggf_off = reg
        .explain_process(
            "lhc-higgs-wg@yr4:ggf",
            e13,
            &BTreeMap::from([("m_h".to_string(), 125.25)]),
        )
        .unwrap();
    assert_recomputes_accurately("bundled yr4 ggf 125.25", &bundled_ggf_off, 1e-12);
    assert_latex_has_no_bare_specials("bundled yr4 ggf 125.25", &bundled_ggf_off.render_latex());

    let (_, yr4_ggf_proc) = reg.resolve_process("lhc-higgs-wg@yr4:ggf", e13).unwrap();
    let ProcessGrid::Grid1D(yr4_grid) = &yr4_ggf_proc.grid else {
        panic!("expected 1D grid for lhc-higgs-wg@yr4:ggf");
    };
    let mut ggf_csv = String::from("m_h,xsec,thu_down,thu_up,pdf_alphas_down,pdf_alphas_up\n");
    for (&x, d) in yr4_grid.nodes_x().iter().zip(yr4_grid.data().iter()) {
        let thu = &d.unc.components["thu"];
        let pdfas = &d.unc.components["pdf_alphas"];
        ggf_csv.push_str(&format!(
            "{x},{},{},{},{},{}\n",
            d.xsec.pb(),
            thu.down * 100.0,
            thu.up * 100.0,
            pdfas.down * 100.0,
            pdfas.up * 100.0
        ));
    }

    let pchip_higgs_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "higgs-yr4-pchip"
edition = "2026.01"
license = "CC-BY-4.0"

[[source]]
key = "LHCHXSWG:2016yr4"
kind = "report"
doi = "10.23731/CYRM-2017-002"
arxiv = "1610.07922"

[[process]]
id = "ggf"
sqrt_s_tev = 13.0
cc = "self"
order = { qcd = "n3lo", ew = "nlo", label = "N3LO QCD + NLO EW (PCHIP)" }
source = "LHCHXSWG:2016yr4"
symbol = '\sigma(gg \to H)'
unit = "pb"
axes = [{ name = "m_h", unit = "GeV", scale = "linear" }]
interp = "pchip"
table = "ggf_13tev.csv"
unc = { kind = "rel_percent", total_rule = "quadrature", correlations = { thu = "higgs_ggf_thu", pdf_alphas = "pdf4lhc15" } }
[process.origin]
kind = "transcribed"
locator = "CERN-2017-002-M (arXiv:1610.07922) ggF 13 TeV table"
printed = "grid"
"#,
        |name| (name == "ggf_13tev.csv").then_some(ggf_csv.as_str()),
    )
    .unwrap();
    reg.mount(pchip_higgs_pack).unwrap();

    let rep_ggf_pchip = reg
        .explain_process(
            "higgs-yr4-pchip:ggf",
            e13,
            &BTreeMap::from([("m_h".to_string(), 125.25)]),
        )
        .unwrap();
    assert_recomputes_accurately("PCHIP yr4 ggf 125.25", &rep_ggf_pchip, 1e-12);
    match &rep_ggf_pchip.derivation {
        Derivation::Interpolated {
            method,
            pchip_slopes: Some((d0, d1)),
            t,
            ..
        } => {
            assert_eq!(*method, InterpMethod::Pchip);
            assert!((t - 0.5).abs() < 1e-12);
            assert!(d0.is_finite() && *d0 < 0.0);
            assert!(d1.is_finite() && *d1 < 0.0);
        }
        other => panic!("expected PCHIP Derivation::Interpolated with slopes, got {other:?}"),
    }

    let txt_ggf = rep_ggf_pchip.render_text();
    assert!(txt_ggf.contains("x0=125.2, x1=125.3, t=0.500000, h=0.100000, d0="));
    assert!(txt_ggf.contains("d1="));
    assert!(txt_ggf.contains("h00(t)*ln(48.44) + h10(t)*h*d0 + h01(t)*ln(48.37) + h11(t)*h*d1"));

    let tex_ggf = rep_ggf_pchip.render_latex();
    assert_latex_has_no_bare_specials("PCHIP yr4 ggf 125.25 LaTeX", &tex_ggf);
    assert!(tex_ggf.contains("x_0=125.2,\\;x_1=125.3,\\;t=0.500000,\\;h=0.100000,\\;d_0="));
    assert!(tex_ggf.contains(
        "h_{00}(t)\\ln 48.44 + h_{10}(t)\\,h\\,d_0 + h_{01}(t)\\ln 48.37 + h_{11}(t)\\,h\\,d_1"
    ));

    // 2. Synthetic SUSY PCHIP curve (log-scaled mass axis, native fb unit -> UnitConversion to pb!).
    let susy_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "susy-pchip"
edition = "2026.01"
license = "CC-BY-4.0"

[[source]]
key = "SUSYWG:2026"
kind = "paper"
arxiv = "2601.24680"

[[process]]
id = "gluino_pair"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", resum = "nnll", label = "NNLOapprox+NNLL" }
source = "SUSYWG:2026"
symbol = '\sigma(pp \to \tilde{g}\tilde{g})'
unit = "fb"
axes = [{ name = "m_gluino", unit = "GeV", scale = "log" }]
interp = "pchip"
unc = { kind = "rel_percent", total_rule = "quadrature", correlations = { scale = "susy_gg_scale", pdf_alphas = "pdf4lhc21" } }
columns = ["m_gluino", "xsec", "scale_down", "scale_up", "pdf_alphas_down", "pdf_alphas_up"]
points = [
  [1000.0, 380.0, 12.0, 10.0, 6.0, 6.0],
  [1400.0,  31.5, 13.0, 11.0, 7.5, 7.5],
  [1800.0,   3.4, 14.5, 12.0, 9.5, 9.5],
  [2200.0,   0.42, 16.0, 13.5, 12.0, 12.0],
  [2600.0,   0.055, 18.0, 15.0, 15.0, 15.0],
]
[process.origin]
kind = "transcribed"
locator = "SUSY WG NNLOapprox+NNLL gluino-pair table"
printed = "grid"
printed_unit = "fb"
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(susy_pack).unwrap();

    let rep_susy = reg
        .explain_process(
            "susy-pchip:gluino_pair",
            e13p6,
            &BTreeMap::from([("m_gluino".to_string(), 1600.0)]),
        )
        .unwrap();
    assert_recomputes_accurately("SUSY PCHIP gluino_pair 1600", &rep_susy, 1e-12);

    let expected_h = 1800.0_f64.ln() - 1400.0_f64.ln();
    let expected_t = (1600.0_f64.ln() - 1400.0_f64.ln()) / expected_h;

    let txt_susy = rep_susy.render_text();
    assert!(
        txt_susy.contains(&format!(
            "x0=1400, x1=1800, t={expected_t:.6}, h={expected_h:.6}, d0="
        )),
        "SUSY PCHIP text missing expected log-axis knots/t/h/d0:\n{txt_susy}"
    );
    assert!(txt_susy.contains("d1="));
    assert!(txt_susy.contains("h00(t)*ln(31.5) + h10(t)*h*d0 + h01(t)*ln(3.4) + h11(t)*h*d1"));

    let tex_susy = rep_susy.render_latex();
    assert_latex_has_no_bare_specials("SUSY PCHIP gluino_pair 1600 LaTeX", &tex_susy);
    assert!(
        tex_susy.contains(&format!(
            "x_0=1400,\\;x_1=1800,\\;t={expected_t:.6},\\;h={expected_h:.6},\\;d_0="
        )),
        "SUSY PCHIP LaTeX missing expected log-axis knots/t/h/d0:\n{tex_susy}"
    );
    assert!(tex_susy.contains(
        "h_{00}(t)\\ln 31.5 + h_{10}(t)\\,h\\,d_0 + h_{01}(t)\\ln 3.4 + h_{11}(t)\\,h\\,d_1"
    ));
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract_all_cite_keys(tex: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut rest = tex;
    while let Some(pos) = rest.find("\\cite{") {
        let after = &rest[pos + "\\cite{".len()..];
        let end = after
            .find('}')
            .expect("unclosed \\cite{...} macro in exported LaTeX");
        for k in after[..end].split(',') {
            let trimmed = k.trim();
            if !trimmed.is_empty() {
                keys.insert(trimmed.to_string());
            }
        }
        rest = &after[end + 1..];
    }
    keys
}

#[test]
fn pdg_rule_354_siunitx_unicode_and_live_pdflatex_bibtex_provenance_appendix() {
    let mut reg = hep_xsec::bundled_registry().unwrap();

    // 1. Verify PDG Rule-354 across ALL 3 regimes (100..=354, 355..=949, 950..=999) with asymmetric
    //    bounds AND `--siunitx` symmetric + asymmetric rendering via `export_table`!
    let pdg_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "pdg354-test"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "PDGRuleTest:2026"
arxiv = "2601.35400"

[[process]]
id = "reg1_sym"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "PDGRuleTest:2026"
unit = "pb"
value = 1.2345
[process.unc]
kind = "abs"
total_rule = "quadrature"
scale = { down = 0.0354, up = 0.0354 }

[[process]]
id = "reg1_asym"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "PDGRuleTest:2026"
unit = "pb"
value = 52.17
[process.unc]
kind = "abs"
total_rule = "quadrature"
scale = { down = 3.86, up = 2.92 }

[[process]]
id = "reg2_sym"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "PDGRuleTest:2026"
unit = "pb"
value = 1.2345
[process.unc]
kind = "abs"
total_rule = "quadrature"
scale = { down = 0.0355, up = 0.0355 }

[[process]]
id = "reg2_asym"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "PDGRuleTest:2026"
unit = "pb"
value = 1.2345
[process.unc]
kind = "abs"
total_rule = "quadrature"
scale = { down = 0.0949, up = 0.0420 }

[[process]]
id = "reg3_sym"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "PDGRuleTest:2026"
unit = "pb"
value = 12.34
[process.unc]
kind = "abs"
total_rule = "quadrature"
scale = { down = 0.96, up = 0.96 }

[[process]]
id = "reg3_asym"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", label = "NNLO" }
source = "PDGRuleTest:2026"
unit = "pb"
value = 12.34
[process.unc]
kind = "abs"
total_rule = "quadrature"
scale = { down = 1.43, up = 0.97 }
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pdg_pack).unwrap();

    let m_pdg = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "R1_Sym"
process = "pdg354-test:reg1_sym"
[[sample]]
name = "R1_Asym"
process = "pdg354-test:reg1_asym"
[[sample]]
name = "R2_Sym"
process = "pdg354-test:reg2_sym"
[[sample]]
name = "R2_Asym"
process = "pdg354-test:reg2_asym"
[[sample]]
name = "R3_Sym"
process = "pdg354-test:reg3_sym"
[[sample]]
name = "R3_Asym"
process = "pdg354-test:reg3_asym"
"#,
    )
    .unwrap();
    let lock_pdg = build_lock(&m_pdg, &reg, LockOptions::new()).unwrap().lock;

    let tex_pdg_plain = export_table(
        &lock_pdg,
        &LatexOptions::new()
            .with_rounding(LatexRounding::Pdg354)
            .with_siunitx(false),
    )
    .unwrap();
    // Regime 1 (100..=354 -> 2 sig figs): 0.0354 -> 0.035; 2.92 / 3.86 -> +2.9 / -3.9
    assert!(
        tex_pdg_plain.contains("$1.235 \\pm 0.035$"),
        "{tex_pdg_plain}"
    );
    assert!(
        tex_pdg_plain.contains("$52.2^{+2.9}_{-3.9}$"),
        "{tex_pdg_plain}"
    );
    // Regime 2 (355..=949 -> 1 sig fig): 0.0355 -> 0.04; +0.042/-0.0949 -> +0.04/-0.09
    assert!(
        tex_pdg_plain.contains("$1.23 \\pm 0.04$"),
        "{tex_pdg_plain}"
    );
    assert!(
        tex_pdg_plain.contains("$1.23^{+0.04}_{-0.09}$"),
        "{tex_pdg_plain}"
    );
    // Regime 3 (950..=999 -> round up to 1000 keeping 2 sig figs): 0.96 -> 1.0; +0.97/-1.43 -> +1.0/-1.4
    assert!(tex_pdg_plain.contains("$12.3 \\pm 1.0$"), "{tex_pdg_plain}");
    assert!(
        tex_pdg_plain.contains("$12.3^{+1.0}_{-1.4}$"),
        "{tex_pdg_plain}"
    );

    let tex_pdg_si = export_table(
        &lock_pdg,
        &LatexOptions::new()
            .with_rounding(LatexRounding::Pdg354)
            .with_siunitx(true),
    )
    .unwrap();
    assert!(
        tex_pdg_si.contains("$\\num{1.235} \\pm \\num{0.035}$"),
        "{tex_pdg_si}"
    );
    assert!(
        tex_pdg_si.contains("$\\num{52.2}^{+\\num{2.9}}_{-\\num{3.9}}$"),
        "{tex_pdg_si}"
    );
    assert!(
        tex_pdg_si.contains("$\\num{12.3} \\pm \\num{1.0}$"),
        "{tex_pdg_si}"
    );

    // 2. Unicode physics symbol escaping must yield pure ASCII `\ensuremath{...}` / dashes.
    let unicode_escaped = escape_latex("σ(pp → X) at √s = 13.6 TeV: μ_R ± α_s × 10⁻² — verified");
    assert!(
        unicode_escaped.is_ascii(),
        "escaped string must be pure ASCII: {unicode_escaped}"
    );
    assert!(unicode_escaped.contains("\\ensuremath{\\sigma}"));
    assert!(unicode_escaped.contains("\\ensuremath{\\to}"));
    assert!(unicode_escaped.contains("\\ensuremath{\\pm}"));
    assert!(unicode_escaped.contains("\\ensuremath{\\alpha}"));
    assert!(unicode_escaped.contains("---"));

    // 3. Complete multi-sample lockfile: exact scalar, BR^2 product, override, suppressed lint,
    //    off-node PCHIP curve, and Unicode caption + reasons -> table + provenance appendix + BibTeX!
    let pchip_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "susy-doc"
edition = "2026.01"
license = "CC-BY-4.0"

[[source]]
key = "SUSYDoc:2026"
kind = "paper"
arxiv = "2601.54321"
bibtex = '''@article{SUSYDoc:2026,
  author  = {Physicist, A. and Theorist, B.},
  title   = {Benchmark Gluino-Pair Cross Sections at 13.6 TeV},
  journal = {JHEP},
  year    = {2026},
  eprint  = {2601.54321}
}'''

[[process]]
id = "gluino_pair"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", resum = "nnll", label = "NNLOapprox+NNLL" }
source = "SUSYDoc:2026"
symbol = '\sigma(pp \to \tilde{g}\tilde{g})'
unit = "fb"
axes = [{ name = "m_gluino", unit = "GeV", scale = "log" }]
interp = "pchip"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m_gluino", "xsec", "scale_down", "scale_up", "pdf_alphas_down", "pdf_alphas_up"]
points = [
  [1000.0, 380.0, 12.0, 10.0, 6.0, 6.0],
  [1400.0,  31.5, 13.0, 11.0, 7.5, 7.5],
  [1800.0,   3.4, 14.5, 12.0, 9.5, 9.5],
  [2200.0,   0.42, 16.0, 13.5, 12.0, 12.0],
]
[process.origin]
kind = "transcribed"
locator = "SUSYDoc Table 1 (13.6 TeV, fb)"
printed = "grid"
printed_unit = "fb"
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pchip_pack).unwrap();

    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_Scalar_13p6"
process = "lhc-top:ttbar"
generator = { xsec_pb = 920.0, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TTTo2L2Nu_BR2"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TT_Override_Bench"
process = "lhc-top:ttbar"
generator = { xsec_pb = 920.0, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "VBF_Suppressed_XS010"
process = "lhc-higgs-wg@interim-2024:vbf"
params = { m_h = 125.09 }
allow_lints = [{ rule = "XS010", reason = "Theory-only benchmark: σ(VBF) ± 2% at μ_R = m_H — no MC witness yet" }]

[[sample]]
name = "Gluino_PCHIP_1600"
process = "susy-doc:gluino_pair"
params = { m_gluino = 1600.0 }
generator = { xsec_pb = 0.010, source = "GenXSecAnalyzer", matching = "none" }

[[override]]
sample = "TT_Override_Bench"
set = { xsec_pb = 100.0 }
reason = "ARC #1 benchmark: σ = 100 pb (±5%), α_s & μ_R fixed — verified"
source = "CMS AN 2026-001"
"#,
    )
    .unwrap();
    let res = build_lock(&manifest, &reg, LockOptions::new()).unwrap();
    assert_eq!(res.lint_report.denied_count(), 0);
    let lock = res.lock;
    assert_eq!(lock.payload.suppressed_lints.len(), 1);
    assert_eq!(lock.payload.suppressed_lints[0].code, "XS010");

    let table_opts = LatexOptions::new()
        .with_provenance_appendix(true)
        .with_siunitx(true)
        .with_rounding(LatexRounding::Pdg354)
        .with_caption("Run 3 cross sections: σ(pp → X) at √s = 13.6 TeV — α_s & μ_R audit");
    let tex_body = export_table_resolved(&lock, Some(&reg), &table_opts).unwrap();
    let longtable_body = export_table_resolved(
        &lock,
        Some(&reg),
        &LatexOptions::new()
            .with_longtable(true)
            .with_siunitx(true)
            .with_rounding(LatexRounding::Pdg354)
            .with_caption("Longtable summary for σ(pp → X) at 13.6 TeV"),
    )
    .unwrap();
    let bib_content = export_bibtex(&lock);

    // 1-to-1 `\cite{...}` coverage against `cited_keys(&lock)`!
    let expected_keys = cited_keys(&lock);
    assert!(!expected_keys.is_empty());
    let emitted_keys = extract_all_cite_keys(&tex_body);
    assert_eq!(
        emitted_keys, expected_keys,
        "1-to-1 \\cite{{...}} coverage mismatch between table+appendix and cited_keys(lock)"
    );
    for key in &expected_keys {
        assert!(
            bib_content.contains(&format!("{{{key},")),
            "BibTeX missing entry for cited key '{key}':\n{bib_content}"
        );
    }

    // Verify PCHIP cubic Hermite block landed cleanly inside the provenance appendix.
    assert!(tex_body.contains("\\subsection*{Cross-Section Provenance Appendix}"));
    assert!(tex_body.contains("h_{00}(t)\\ln 31.5"));

    // 4. Live `pdflatex -> bibtex -> pdflatex -> pdflatex` compilation when tools are on PATH!
    let has_pdflatex = Command::new("pdflatex")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let has_bibtex = Command::new("bibtex")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    if has_pdflatex && has_bibtex {
        let tmp_dir = std::env::temp_dir().join(format!(
            "hep_xsec_latex_audit_{}_{}",
            std::process::id(),
            &lock.lock_sha256[..12]
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let _guard = TempDirGuard(tmp_dir.clone());

        fs::write(tmp_dir.join("refs.bib"), &bib_content).unwrap();

        let full_doc = format!(
            concat!(
                "\\documentclass{{article}}\n",
                "\\usepackage[margin=1.5cm]{{geometry}}\n",
                "\\usepackage{{amsmath}}\n",
                "\\usepackage{{booktabs}}\n",
                "\\usepackage{{siunitx}}\n",
                "\\usepackage{{longtable}}\n",
                "\\usepackage{{url}}\n",
                "\\begin{{document}}\n",
                "\\section*{{hep-xsec v0.2.0 Automated LaTeX Audit}}\n",
                "{}\n",
                "\\clearpage\n",
                "{}\n",
                "\\bibliographystyle{{unsrt}}\n",
                "\\bibliography{{refs}}\n",
                "\\end{{document}}\n"
            ),
            tex_body, longtable_body
        );
        fs::write(tmp_dir.join("audit.tex"), &full_doc).unwrap();

        let run_step = |program: &str, args: &[&str], step: &str| {
            let out = Command::new(program)
                .args(args)
                .current_dir(&tmp_dir)
                .output()
                .unwrap_or_else(|e| panic!("failed to spawn {program} ({step}): {e}"));
            assert!(
                out.status.success(),
                "{program} failed at {step} (status={}):\nSTDOUT:\n{}\nSTDERR:\n{}\nTEX:\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
                full_doc
            );
        };

        run_step(
            "pdflatex",
            &["-interaction=nonstopmode", "-halt-on-error", "audit.tex"],
            "pass 1",
        );
        run_step("bibtex", &["audit"], "bibtex");
        run_step(
            "pdflatex",
            &["-interaction=nonstopmode", "-halt-on-error", "audit.tex"],
            "pass 2",
        );
        run_step(
            "pdflatex",
            &["-interaction=nonstopmode", "-halt-on-error", "audit.tex"],
            "pass 3",
        );

        let log = fs::read_to_string(tmp_dir.join("audit.log")).unwrap();
        let blg = fs::read_to_string(tmp_dir.join("audit.blg")).unwrap();
        assert!(
            !blg.contains("Warning--I didn't find a database entry"),
            "BibTeX reported missing database entry:\n{blg}"
        );
        assert!(
            !log.contains("There were undefined citations"),
            "pdflatex reported undefined citations:\n{log}"
        );
        assert!(
            !log.contains("There were undefined references"),
            "pdflatex reported undefined references:\n{log}"
        );
        assert!(
            !log.contains("Citation `") || !log.contains("undefined on input line"),
            "pdflatex reported undefined citation warning:\n{log}"
        );

        let pdf_meta = fs::metadata(tmp_dir.join("audit.pdf")).expect("audit.pdf must exist");
        assert!(
            pdf_meta.len() > 1000,
            "compiled audit.pdf looks unexpectedly tiny ({} bytes)",
            pdf_meta.len()
        );
    }
}

// ============================================================================
// Wave 3 Audit Regression Tests (B1, B6, M4 + live pdflatex, M5, m2)
// ============================================================================

#[test]
fn b1_product_independent_folds_empty_component_given_factors_into_total_component() {
    use hep_xsec::{UncFactor, UncFactorRole};

    let reg = hep_xsec::bundled_registry().unwrap();
    let e13 = SqrtSGeV::from_tev(13.0).unwrap();
    let mh = BTreeMap::from([("m_h".to_string(), 125.09)]);

    let bbh = reg.lookup("lhc-higgs-wg@yr4:bbh", e13, &mh).unwrap();
    let (_, br_bb_rec) = reg.resolve_br("lhc-higgs-wg@yr4:br_h_to_bb").unwrap();
    let (_, br_bb_unc) = br_bb_rec.evaluate(&mh).unwrap();
    assert!(bbh.eval.unc.components.is_empty());
    assert!(!br_bb_unc.components.is_empty());

    let bbh_tot = bbh.eval.unc.total().unwrap();
    let br_tot = br_bb_unc.total().unwrap();

    // Unlabelled `product_independent` folds non-decomposable anchor & BR factors into distinct
    // `anchor` and `br_factor1` components under `TotalRule::Quadrature` (`given_total = None`),
    // preserving exact quadrature variance without colliding or overcounting!
    let prod = TheoryUnc::product_independent(&[&bbh.eval.unc, &br_bb_unc]).unwrap();
    assert_eq!(prod.total_rule, hep_xsec::TotalRule::Quadrature);
    assert!(prod.given_total.is_none());
    let anchor_comp = prod
        .components
        .get("anchor")
        .expect("empty-component bbH anchor must be folded into 'anchor' component");
    assert!(anchor_comp.correlation.is_none());
    assert!((anchor_comp.down - bbh_tot.down).abs() < 1e-12);
    assert!((anchor_comp.up - bbh_tot.up).abs() < 1e-12);

    let br_comp = prod
        .components
        .get("br_factor1")
        .expect("non-decomposable br_h_to_bb must be folded into 'br_factor1' component");
    assert!(br_comp.correlation.is_none());
    assert!((br_comp.down - br_tot.down).abs() < 1e-12);
    assert!((br_comp.up - br_tot.up).abs() < 1e-12);

    let prod_tot = prod.total().unwrap();
    assert!((prod_tot.down - libm::sqrt(bbh_tot.down.powi(2) + br_tot.down.powi(2))).abs() < 1e-12);
    assert!((prod_tot.up - libm::sqrt(bbh_tot.up.powi(2) + br_tot.up.powi(2))).abs() < 1e-12);

    // Labelled `product_factors` assigns canonical pack correlation tags and slug keys!
    let labelled = TheoryUnc::product_factors(&[
        UncFactor::new(
            UncFactorRole::Anchor,
            Some("lhc-higgs-wg@yr4:bbh"),
            &bbh.eval.unc,
        ),
        UncFactor::new(
            UncFactorRole::Br,
            Some("lhc-higgs-wg@yr4:br_h_to_bb"),
            &br_bb_unc,
        ),
    ])
    .unwrap();
    assert_eq!(labelled.total_rule, hep_xsec::TotalRule::Quadrature);
    assert_eq!(
        labelled.components["anchor"].correlation.as_deref(),
        Some("lhc-higgs-wg:bbh/anchor")
    );
    assert_eq!(
        labelled.components["br_h_to_bb"].correlation.as_deref(),
        Some("lhc-higgs-wg:br_h_to_bb")
    );
    let lab_tot = labelled.total().unwrap();
    assert!((lab_tot.down - prod_tot.down).abs() < 1e-12);
    assert!((lab_tot.up - prod_tot.up).abs() < 1e-12);

    // Multiplying TWO empty-component factors keeps both distinct under Quadrature with exact total.
    let (_, br_4l_rec) = reg.resolve_br("lhc-higgs-wg@yr4:br_h_to_4l").unwrap();
    let (_, br_4l_unc) = br_4l_rec.evaluate(&mh).unwrap();
    assert!(br_4l_unc.components.is_empty());
    let prod_two = TheoryUnc::product_independent(&[&bbh.eval.unc, &br_4l_unc]).unwrap();
    let br4l_tot = br_4l_unc.total().unwrap();
    assert_eq!(prod_two.total_rule, hep_xsec::TotalRule::Quadrature);
    let tot_two = prod_two.total().unwrap();
    assert!(
        (tot_two.down - libm::sqrt(bbh_tot.down.powi(2) + br4l_tot.down.powi(2))).abs() < 1e-12
    );
    assert!((tot_two.up - libm::sqrt(bbh_tot.up.powi(2) + br4l_tot.up.powi(2))).abs() < 1e-12);
}

#[test]
fn b6_sum_processes_with_provenance_enforces_units_and_auto_converts_fb_to_pb() {
    use hep_xsec::{CrossSection, XsecUnit};

    let unc_zero = TheoryUnc::zero();
    let pb_deriv = Derivation::Transcribed {
        pack_id: "test".into(),
        edition: "2026".into(),
        entry_id: "test:a".into(),
        coords: BTreeMap::new(),
        source_key: "Test:2026".into(),
        locator: Some("Table 1".into()),
        printed: Some("2.0 pb".into()),
        unit: Some(XsecUnit::Pb),
        value: 2.0,
        symbol: None,
    };

    // 1. 1.0 fb derivation paired with 1.0 pb cross section (1000x mismatch!) MUST be rejected.
    let bad_fb_deriv = Derivation::Transcribed {
        pack_id: "test".into(),
        edition: "2026".into(),
        entry_id: "test:b".into(),
        coords: BTreeMap::new(),
        source_key: "Test:2026".into(),
        locator: Some("Table 1".into()),
        printed: Some("1.0 fb".into()),
        unit: Some(XsecUnit::Fb),
        value: 1.0,
        symbol: None,
    };
    assert!(TheoryUnc::sum_processes_with_provenance(
        &[
            ProvenanceSumTerm {
                pack_id: "test",
                xsec: CrossSection::from_pb(1.0).unwrap(),
                unc: &unc_zero,
                derivation: &bad_fb_deriv,
            },
            ProvenanceSumTerm {
                pack_id: "test",
                xsec: CrossSection::from_pb(2.0).unwrap(),
                unc: &unc_zero,
                derivation: &pb_deriv,
            },
        ],
        &BTreeSet::new(),
    )
    .is_err());

    // 2. Dimensionless derivation (unit = None) MUST be rejected.
    let dimensionless = Derivation::Literal {
        label: "dimless".into(),
        unit_label: None,
        value: 1.0,
        note: None,
    };
    assert!(TheoryUnc::sum_processes_with_provenance(
        &[ProvenanceSumTerm {
            pack_id: "test",
            xsec: CrossSection::from_pb(1.0).unwrap(),
            unc: &unc_zero,
            derivation: &dimensionless,
        }],
        &BTreeSet::new(),
    )
    .is_err());

    // 3. Valid 1000.0 fb derivation paired with 1.0 pb cross section auto-wraps in `UnitConversion`.
    let valid_fb_deriv = Derivation::Transcribed {
        pack_id: "test".into(),
        edition: "2026".into(),
        entry_id: "test:b".into(),
        coords: BTreeMap::new(),
        source_key: "Test:2026".into(),
        locator: Some("Table 1".into()),
        printed: Some("1000.0 fb".into()),
        unit: Some(XsecUnit::Fb),
        value: 1000.0,
        symbol: None,
    };
    let res = TheoryUnc::sum_processes_with_provenance(
        &[
            ProvenanceSumTerm {
                pack_id: "test",
                xsec: CrossSection::from_pb(1.0).unwrap(),
                unc: &unc_zero,
                derivation: &valid_fb_deriv,
            },
            ProvenanceSumTerm {
                pack_id: "test",
                xsec: CrossSection::from_pb(2.0).unwrap(),
                unc: &unc_zero,
                derivation: &pb_deriv,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    assert!((res.xsec.pb() - 3.0).abs() < 1e-12);
    assert!((res.derivation.recompute_value().unwrap() - 3.0).abs() < 1e-12);
    match &res.derivation {
        Derivation::Sum { terms, .. } => {
            assert!(matches!(
                terms[0],
                Derivation::UnitConversion {
                    from: XsecUnit::Fb,
                    to: XsecUnit::Pb,
                    ..
                }
            ));
        }
        other => panic!("expected Derivation::Sum, got {other:?}"),
    }
}

#[test]
fn m5_cross_pack_pdf_alphas_coalescing_enforces_guard_and_never_promotes_tags() {
    use hep_xsec::{CrossSection, ProcessSumTerm, TotalRule, UncComponent, XsecError, XsecUnit};

    // Pack A: tagged `pdf` ("pdf4lhc21") + UNTAGGED `alphas` (None)
    let u_a = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([
            (
                "pdf".to_string(),
                UncComponent::new(0.03, 0.03, Some("pdf4lhc21".to_string())).unwrap(),
            ),
            (
                "alphas".to_string(),
                UncComponent::new(0.04, 0.04, None).unwrap(),
            ),
        ]),
    )
    .unwrap();
    // Pack B: tagged `pdf_alphas` ("pdf4lhc21")
    let u_b = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([(
            "pdf_alphas".to_string(),
            UncComponent::new(0.05, 0.05, Some("pdf4lhc21".to_string())).unwrap(),
        )]),
    )
    .unwrap();

    // 1. Without declaring "alphas" cross-pack uncorrelated: MUST fail with UncorrelatedCrossPackSum on "alphas"!
    let err = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: "pack-a",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_a,
            },
            ProcessSumTerm {
                pack_id: "pack-b",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_b,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap_err();
    assert!(
        matches!(err, XsecError::UncorrelatedCrossPackSum { ref component, .. } if component == "alphas"),
        "expected UncorrelatedCrossPackSum on 'alphas', got {err:?}"
    );

    // 2. Declaring "alphas" cross-pack uncorrelated succeeds, does NOT promote Pack A's coalesced
    //    `pdf_alphas` to `"pdf4lhc21"` (combines in quadrature, NOT linearly!), and emits the
    //    `(declared cross-pack uncorrelated)` note in `sum_processes_with_provenance`.
    let declared = BTreeSet::from(["alphas".to_string()]);
    let d_a = Derivation::Transcribed {
        pack_id: "pack-a".into(),
        edition: "2026".into(),
        entry_id: "pack-a:proc_a".into(),
        coords: BTreeMap::new(),
        source_key: "A:2026".into(),
        locator: None,
        printed: None,
        unit: Some(XsecUnit::Pb),
        value: 10.0,
        symbol: None,
    };
    let d_b = Derivation::Transcribed {
        pack_id: "pack-b".into(),
        edition: "2026".into(),
        entry_id: "pack-b:proc_b".into(),
        coords: BTreeMap::new(),
        source_key: "B:2026".into(),
        locator: None,
        printed: None,
        unit: Some(XsecUnit::Pb),
        value: 10.0,
        symbol: None,
    };
    let res = TheoryUnc::sum_processes_with_provenance(
        &[
            ProvenanceSumTerm {
                pack_id: "pack-a",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_a,
                derivation: &d_a,
            },
            ProvenanceSumTerm {
                pack_id: "pack-b",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_b,
                derivation: &d_b,
            },
        ],
        &declared,
    )
    .unwrap();
    // Pack A coalesced pdf_alphas = sqrt(0.03^2 + 0.04^2) = 0.05 (abs = 0.5 pb, untagged -> 0.025).
    // Pack B pdf_alphas = 0.05 (abs = 0.5 pb, tag="pdf4lhc21" -> 0.025 under pdf_alphas__pdf4lhc21).
    // Per-(name, tag) preservation keeps Pack B's correlation tag intact while never promoting Pack A,
    // and the quadrature total is sqrt(0.5^2 + 0.5^2) / 20 = 0.05 / sqrt(2), NOT linear 0.05!
    let expected_quad = 0.05 / libm::sqrt(2.0);
    assert!(
        (res.unc.components["pdf_alphas"].down - 0.025).abs() < 1e-12,
        "expected untagged pdf_alphas 0.025, got {}",
        res.unc.components["pdf_alphas"].down
    );
    assert!(res.unc.components["pdf_alphas"].correlation.is_none());
    assert!(
        (res.unc.components["pdf_alphas__pdf4lhc21"].down - 0.025).abs() < 1e-12,
        "expected tagged pdf_alphas__pdf4lhc21 0.025, got {}",
        res.unc.components["pdf_alphas__pdf4lhc21"].down
    );
    assert_eq!(
        res.unc.components["pdf_alphas__pdf4lhc21"]
            .correlation
            .as_deref(),
        Some("pdf4lhc21")
    );
    assert!(
        (res.unc.total().unwrap().down - expected_quad).abs() < 1e-12,
        "expected quadrature total {expected_quad}, got {}",
        res.unc.total().unwrap().down
    );
    assert!(
        res.unc_derivation
            .notes
            .iter()
            .any(|n| n.contains("(declared cross-pack uncorrelated)")),
        "missing cross-pack uncorrelated note: {:?}",
        res.unc_derivation.notes
    );

    // 3. Distinct tags on `pdf` ("tag1") vs `alphas` ("tag2") MUST NOT silently promote `alphas` to `"tag1"`.
    let u_diff_tags = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([
            (
                "pdf".to_string(),
                UncComponent::new(0.03, 0.03, Some("tag1".to_string())).unwrap(),
            ),
            (
                "alphas".to_string(),
                UncComponent::new(0.04, 0.04, Some("tag2".to_string())).unwrap(),
            ),
        ]),
    )
    .unwrap();
    let u_tag1 = TheoryUnc::new(
        TotalRule::Quadrature,
        None,
        BTreeMap::from([(
            "pdf_alphas".to_string(),
            UncComponent::new(0.05, 0.05, Some("tag1".to_string())).unwrap(),
        )]),
    )
    .unwrap();
    let (_, diff_unc) = TheoryUnc::sum_processes(
        &[
            ProcessSumTerm {
                pack_id: "pack-a",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_diff_tags,
            },
            ProcessSumTerm {
                pack_id: "pack-b",
                xsec: CrossSection::from_pb(10.0).unwrap(),
                unc: &u_tag1,
            },
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    assert!((diff_unc.components["pdf_alphas"].down - 0.025).abs() < 1e-12);
    assert!(diff_unc.components["pdf_alphas"].correlation.is_none());
    assert!((diff_unc.components["pdf_alphas__tag1"].down - 0.025).abs() < 1e-12);
    assert_eq!(
        diff_unc.components["pdf_alphas__tag1"]
            .correlation
            .as_deref(),
        Some("tag1")
    );
    assert!((diff_unc.total().unwrap().down - expected_quad).abs() < 1e-12);
}

#[test]
fn m4_and_m2_provenance_latex_pb_inv_compiles_with_pdflatex_and_interp_bounds_checked() {
    use hep_xsec::{
        build_ledger, plan_reweight, AxisScale, LedgerManifest, LedgerOptions, SignedNormPolicy,
    };

    let reg = hep_xsec::bundled_registry().unwrap();

    // 1. M4 + m2: Ledger `explain_sample` (contains `pb^-1` literal AND negative `sumW` with power `-1`)
    //    plus lock reweight `explain_sample` (duplicate `\sigma(pp \to t\bar{t})` symbols on new/old!).
    let m1 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22^tilde~ref"
dataset = "/TT_22_tilde/NANOAODSIM"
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
name = "TT_22^tilde~ref"
dataset = "/TT_22_tilde/NANOAODSIM"
process = "lhc-top:ttbar"
filter_eff = 0.6
"#,
    )
    .unwrap();
    let l1 = build_lock(&m1, &reg, LockOptions::new()).unwrap().lock;
    let l2 = build_lock(&m2, &reg, LockOptions::new()).unwrap().lock;

    let lm = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 26.67
[[sample]]
name = "TT_22^tilde~ref"
sum_gen_weights = 50000.0
n_events_raw = 50000
"#,
    )
    .unwrap();
    let led = build_ledger(&lm, &l1, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let rep_w = led
        .explain_sample("TT_22^tilde~ref", &l1, Some(&reg))
        .unwrap();
    let tex_w = rep_w.render_latex();
    assert_latex_has_no_bare_specials("ledger explain_sample special chars", &tex_w);
    // Special chars (`^`, `~`) MUST be inside `\text{...}` (never `\mathrm{...}` where `\textasciicircum` fails pdflatex!).
    assert!(
        tex_w.contains("\\text{sigma\\_eff(TT\\_22\\textasciicircum{}tilde\\textasciitilde{}ref)}"),
        "expected \\text{{...}} wrapping escaped special chars in LaTeX:\n{tex_w}"
    );
    assert!(
        !tex_w.contains("\\mathrm{sigma"),
        "invalid \\textasciicircum inside \\mathrm:\n{tex_w}"
    );

    // Direct `Derivation::Literal` with `unit_label: Some("pb^-1")` renders `\text{pb\textasciicircum{}-1}` inside `align*`!
    let rep_lumi = ExplainReport::from_derivation(
        "L_Run3",
        Some(13.6),
        Derivation::Literal {
            label: "L_Run3".into(),
            unit_label: Some("pb^-1".into()),
            value: 26670.0,
            note: Some("Run 3 luminosity".into()),
        },
        None,
        BTreeMap::new(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let tex_lumi = rep_lumi.render_latex();
    assert_latex_has_no_bare_specials("literal pb^-1", &tex_lumi);
    assert!(
        tex_lumi.contains("\\text{pb\\textasciicircum{}-1}"),
        "expected \\text{{pb\\textasciicircum{{}}-1}} in Literal LaTeX:\n{tex_lumi}"
    );
    assert!(
        !tex_lumi.contains("\\mathrm{pb\\textasciicircum"),
        "invalid \\textasciicircum inside \\mathrm:\n{tex_lumi}"
    );

    // Reweight ratio with identical child symbol must distinguish `sigma_new` and `sigma_old` labels!
    let rw_plan = plan_reweight(&l1, &l2, Some(&reg)).unwrap();
    let rep_rw = rw_plan
        .explain_sample("TT_22^tilde~ref", Some(&l1), Some(&l2), Some(&reg))
        .unwrap();
    let tex_rw = rep_rw.render_latex();
    assert_latex_has_no_bare_specials("reweight explain_sample", &tex_rw);
    assert!(
        tex_rw.contains("sigma\\_new") && tex_rw.contains("sigma\\_old"),
        "expected distinct sigma_new/sigma_old labels in Product LaTeX:\n{tex_rw}"
    );

    // Negative base with power `-1` must be parenthesized `(-50000)^{-1}`.
    let mut reg_signed = hep_xsec::bundled_registry().unwrap();
    reg_signed
        .mount(
            Pack::from_toml_str(
                r#"
schema = "xsec-pack/0"
id = "m2-neg"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "M2:2026"
arxiv = "2601.55555"
[[process]]
id = "neg_p"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "M2:2026"
unit = "pb"
signed = true
value = -2.5
"#,
                |_| None,
            )
            .unwrap(),
        )
        .unwrap();
    let am_neg = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NegS"
process = "m2-neg:neg_p"
"#,
    )
    .unwrap();
    let lock_neg = build_lock(&am_neg, &reg_signed, LockOptions::new())
        .unwrap()
        .lock;
    let lm_neg = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "NegS"
sum_gen_weights = -50000.0
n_events_raw = 100000
signed_norm_policy = "absolute_magnitude"
"#,
    )
    .unwrap();
    let _ = SignedNormPolicy::AbsoluteMagnitude;
    let led_neg = build_ledger(&lm_neg, &lock_neg, Some(&reg_signed), LedgerOptions::new())
        .unwrap()
        .ledger;
    let rep_neg = led_neg
        .explain_sample("NegS", &lock_neg, Some(&reg_signed))
        .unwrap();
    let tex_neg = rep_neg.render_latex();
    assert!(
        tex_neg.contains("(-50000)^{-1}"),
        "expected parenthesized negative base (-50000)^{{-1}} in LaTeX:\n{tex_neg}"
    );

    // 2. m2: `Interpolated::recompute_value()` rejects out-of-range `t` AND forged `t` disagreeing with coordinates!
    let low_node = Derivation::Transcribed {
        pack_id: "p".into(),
        edition: "1".into(),
        entry_id: "p:x".into(),
        coords: BTreeMap::from([("m".into(), 100.0)]),
        source_key: "S:2026".into(),
        locator: None,
        printed: None,
        unit: Some(hep_xsec::XsecUnit::Pb),
        value: 10.0,
        symbol: None,
    };
    let high_node = Derivation::Transcribed {
        pack_id: "p".into(),
        edition: "1".into(),
        entry_id: "p:x".into(),
        coords: BTreeMap::from([("m".into(), 200.0)]),
        source_key: "S:2026".into(),
        locator: None,
        printed: None,
        unit: Some(hep_xsec::XsecUnit::Pb),
        value: 20.0,
        symbol: None,
    };
    let forged_t_oob = Derivation::Interpolated {
        pack_id: "p".into(),
        edition: "1".into(),
        entry_id: "p:x".into(),
        method: InterpMethod::Linear,
        axis: "m".into(),
        query: 150.0,
        scale: AxisScale::Linear,
        t: 1.5,
        lower: Box::new(low_node.clone()),
        upper: Box::new(high_node.clone()),
        pchip_slopes: None,
        value_space: Some(hep_xsec::ValueSpace::Log),
        unit: Some(hep_xsec::XsecUnit::Pb),
        value: libm::exp(libm::log(10.0) + 1.5 * (libm::log(20.0) - libm::log(10.0))),
        symbol: None,
    };
    assert!(forged_t_oob.recompute_value().is_err());

    // t = 0.2 in [0, 1] but query = 150 on [100, 200] implies expected_t = 0.5!
    let forged_t_mismatch = Derivation::Interpolated {
        pack_id: "p".into(),
        edition: "1".into(),
        entry_id: "p:x".into(),
        method: InterpMethod::Linear,
        axis: "m".into(),
        query: 150.0,
        scale: AxisScale::Linear,
        t: 0.2,
        lower: Box::new(low_node),
        upper: Box::new(high_node),
        pchip_slopes: None,
        value_space: Some(hep_xsec::ValueSpace::Log),
        unit: Some(hep_xsec::XsecUnit::Pb),
        value: libm::exp(libm::log(10.0) + 0.2 * (libm::log(20.0) - libm::log(10.0))),
        symbol: None,
    };
    assert!(forged_t_mismatch.recompute_value().is_err());

    // 3. Compile `tex_w`, `tex_rw`, and `tex_neg` live with `pdflatex` when available!
    let has_pdflatex = Command::new("pdflatex")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if has_pdflatex {
        let tmp_dir =
            std::env::temp_dir().join(format!("hep_xsec_m4_pdflatex_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let _guard = TempDirGuard(tmp_dir.clone());
        let doc = format!(
            concat!(
                "\\documentclass{{article}}\n",
                "\\usepackage{{amsmath}}\n",
                "\\usepackage{{booktabs}}\n",
                "\\begin{{document}}\n",
                "{}\n\n{}\n\n{}\n\n{}\n",
                "\\end{{document}}\n"
            ),
            tex_w, tex_lumi, tex_rw, tex_neg
        );
        fs::write(tmp_dir.join("m4.tex"), &doc).unwrap();
        let out = Command::new("pdflatex")
            .args(["-interaction=nonstopmode", "-halt-on-error", "m4.tex"])
            .current_dir(&tmp_dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "pdflatex failed on M4 align* with pb^-1 & special chars:\nSTDOUT:\n{}\nSTDERR:\n{}\nTEX:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
            doc
        );
    }
}

// ============================================================================
// Pre-Tag v0.2.0 Hardening Regression Tests (B2, M13a, M13b, EXACT vs OK)
// ============================================================================

#[test]
fn b2_unmounted_pchip_and_nd_lock_explain_refuses_without_registry() {
    use hep_xsec::XsecError;

    // 1. PCHIP off-node sample (`susy-b2:gluino_pair` at `m_gluino = 1200 GeV`):
    //    MUST fail with InvalidLock when explained without a registry, and succeed WITH registry!
    let mut reg = hep_xsec::bundled_registry().unwrap();
    let pchip_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "susy-b2"
edition = "2026.01"
license = "CC-BY-4.0"
[[source]]
key = "SUSYB2:2026"
arxiv = "2601.54321"
[[process]]
id = "gluino_pair"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", resum = "nnll", label = "NNLOapprox+NNLL" }
source = "SUSYB2:2026"
symbol = '\sigma(pp \to \tilde{g}\tilde{g})'
unit = "fb"
axes = [{ name = "m_gluino", unit = "GeV", scale = "log" }]
interp = "pchip"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m_gluino", "xsec", "scale_down", "scale_up"]
points = [
  [1000.0, 380.0, 12.0, 10.0],
  [1400.0,  31.5, 13.0, 11.0],
  [1800.0,   3.4, 14.5, 12.0],
  [2200.0,   0.42, 16.0, 13.5],
]
[process.origin]
kind = "transcribed"
locator = "SUSYB2 Table 1"
printed = "grid"
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pchip_pack).unwrap();

    let manifest_pchip = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Gluino_1200"
process = "susy-b2:gluino_pair"
params = { m_gluino = 1200.0 }
"#,
    )
    .unwrap();
    let lock_pchip = build_lock(&manifest_pchip, &reg, LockOptions::new())
        .unwrap()
        .lock;
    assert!(!lock_pchip.payload.samples["Gluino_1200"].exact_node);
    let err = lock_pchip.payload.samples["Gluino_1200"]
        .explain(&lock_pchip, None)
        .unwrap_err();
    assert!(
        matches!(err, XsecError::InvalidLock(ref msg) if msg.contains("PCHIP") || msg.contains("registry")),
        "expected InvalidLock refusing unmounted PCHIP explain, got {err:?}"
    );
    let rep_ok = lock_pchip.payload.samples["Gluino_1200"]
        .explain(&lock_pchip, Some(&reg))
        .unwrap();
    assert_recomputes_accurately("B2 PCHIP mounted explain", &rep_ok, 1e-12);

    // 2. Custom 2D rectilinear grid: BOTH 2-axis off-node AND 1-axis-on / 1-axis-off MUST fail
    //    without a registry and succeed with a registry!
    let mut reg2d = hep_xsec::bundled_registry().unwrap();
    let pack2d = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "b2-grid2d"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "B2:2026"
arxiv = "2601.22222"
[[process]]
id = "grid_2d"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "B2:2026"
unit = "pb"
axes = [
  { name = "mx", unit = "GeV", scale = "linear" },
  { name = "my", unit = "GeV", scale = "linear" },
]
interp = "linear"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["mx", "my", "xsec", "scale_down", "scale_up"]
points = [
  [100.0, 10.0, 10.0, 5.0, 5.0],
  [100.0, 20.0, 20.0, 5.0, 5.0],
  [200.0, 10.0, 40.0, 5.0, 5.0],
  [200.0, 20.0, 80.0, 5.0, 5.0],
]
"#,
        |_| None,
    )
    .unwrap();
    reg2d.mount(pack2d).unwrap();

    let manifest_2d = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Off2D"
process = "b2-grid2d:grid_2d"
params = { mx = 150.0, my = 15.0 }
[[sample]]
name = "SemiOff2D"
process = "b2-grid2d:grid_2d"
params = { mx = 100.0, my = 15.0 }
"#,
    )
    .unwrap();
    let lock_2d = build_lock(&manifest_2d, &reg2d, LockOptions::new())
        .unwrap()
        .lock;
    for sname in ["Off2D", "SemiOff2D"] {
        assert!(!lock_2d.payload.samples[sname].exact_node);
        assert!(
            lock_2d.payload.samples[sname].deferred_brackets.is_none(),
            "{sname}: N-D sample must not carry a 1D deferred_brackets"
        );
        let err = lock_2d.payload.samples[sname]
            .explain(&lock_2d, None)
            .unwrap_err();
        assert!(
            matches!(err, XsecError::InvalidLock(_)),
            "{sname}: expected InvalidLock without registry, got {err:?}"
        );
        let rep = lock_2d.payload.samples[sname]
            .explain(&lock_2d, Some(&reg2d))
            .unwrap();
        assert_recomputes_accurately(&format!("B2 2D mounted {sname}"), &rep, 1e-12);
    }

    // 3. Even a synthetic/legacy lockfile carrying a `deferred_brackets` with `method = "pchip"`
    //    MUST be refused without a registry rather than silently falling back to log-linear!
    let mut forged_val = serde_json::to_value(&lock_pchip.payload).unwrap();
    forged_val["samples"]["Gluino_1200"]["deferred_brackets"] = serde_json::json!({
        "process": {
            "reference": "susy-b2@2026.01:gluino_pair",
            "axis": "m_gluino",
            "scale": "log",
            "method": "pchip",
            "query": 1200.0,
            "lo_x": 1000.0,
            "lo_val": 380.0,
            "hi_x": 1400.0,
            "hi_val": 31.5,
            "unit": "fb",
            "locator": "SUSYB2 Table 1",
            "source_key": "SUSYB2:2026"
        }
    });
    let forged_payload: hep_xsec::LockPayload = serde_json::from_value(forged_val).unwrap();
    let forged_lock = LockFile::from_payload(forged_payload).unwrap();
    let forged_err = forged_lock.payload.samples["Gluino_1200"]
        .explain(&forged_lock, None)
        .unwrap_err();
    assert!(
        matches!(forged_err, XsecError::InvalidLock(ref msg) if msg.contains("PCHIP")),
        "expected InvalidLock rejecting forged PCHIP deferred_brackets without registry, got {forged_err:?}"
    );
}

#[test]
fn m13a_product_sub_equations_generator_matching_lowercase_and_exact_vs_ok() {
    let reg = hep_xsec::bundled_registry().unwrap();

    // 1. Off-node ggF * br_h_to_gamgam * filter_eff=0.5: text AND LaTeX must show
    //    the interpolation sub-equation (query coordinate, t=, both bracket values, method)
    //    BEFORE the final product line!
    let manifest = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "ggF_offnode_Hgg"
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.25 }
br = ["lhc-higgs-wg@yr4:br_h_to_gamgam"]
filter_eff = 0.5
[[sample]]
name = "TTTo2L2Nu"
sqrt_s_tev = 13.6
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
[[sample]]
name = "DY_MLM"
sqrt_s_tev = 13.6
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "mlm", includes = ["matching"] }
[[sample]]
name = "DY_FxFx"
sqrt_s_tev = 13.6
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "fxfx", includes = ["matching"] }
[[sample]]
name = "DY_CKKW"
sqrt_s_tev = 13.6
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "ckkw", includes = ["matching"] }
[[sample]]
name = "DY_None"
sqrt_s_tev = 13.6
generator = { xsec_pb = 6077.22, source = "CMS XSDB", matching = "none" }
"#,
    )
    .unwrap();
    let lock = build_lock(&manifest, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let rep_hgg = lock.payload.samples["ggF_offnode_Hgg"]
        .explain(&lock, Some(&reg))
        .unwrap();
    assert_recomputes_accurately("M13a ggF_offnode_Hgg", &rep_hgg, 1e-12);

    // Extract actual bracket values from the product's interpolated anchor factor.
    let (lower_v, upper_v) = match &rep_hgg.derivation {
        Derivation::Product { factors, .. } => match &factors[0].node {
            Derivation::Interpolated { lower, upper, .. } => (lower.value(), upper.value()),
            other => panic!("expected Interpolated factor, got {other:?}"),
        },
        other => panic!("expected Product derivation, got {other:?}"),
    };
    let lower_s = format!("{lower_v}");
    let upper_s = format!("{upper_v}");

    let txt_hgg = rep_hgg.render_text();
    let tex_hgg = rep_hgg.render_latex();
    let app_hgg = rep_hgg.render_latex_appendix_block();
    assert_latex_has_no_bare_specials("M13a ggF_offnode_Hgg latex", &tex_hgg);
    assert!(
        txt_hgg.contains("sub-equation:")
            && txt_hgg.contains("125.25")
            && txt_hgg.contains("0.500000")
            && txt_hgg.contains(&lower_s)
            && txt_hgg.contains(&upper_s),
        "render_text: missing interpolation sub-equation details:\n{txt_hgg}"
    );
    for (label, rendered) in [
        ("render_latex", &tex_hgg),
        ("render_latex_appendix_block", &app_hgg),
    ] {
        assert!(
            rendered.contains("125.25"),
            "{label}: missing query coordinate 125.25:\n{rendered}"
        );
        assert!(
            rendered.contains("t=0.500000") || rendered.contains("t = 0.500000"),
            "{label}: missing interpolation parameter t=:\n{rendered}"
        );
        assert!(
            rendered.contains(&lower_s) && rendered.contains(&upper_s),
            "{label}: missing bracket values {lower_s} / {upper_s}:\n{rendered}"
        );
    }

    // 2. TTTo2L2Nu: BR^2 product must show the derived w_to_lnu (3 * 0.1086 = 0.3258) sub-equation!
    let rep_tt = lock.payload.samples["TTTo2L2Nu"]
        .explain(&lock, Some(&reg))
        .unwrap();
    assert_recomputes_accurately("M13a TTTo2L2Nu", &rep_tt, 1e-12);
    let txt_tt = rep_tt.render_text();
    let tex_tt = rep_tt.render_latex();
    assert_latex_has_no_bare_specials("M13a TTTo2L2Nu latex", &tex_tt);
    assert!(
        txt_tt.contains("sub-equation:") && txt_tt.contains("3 * 0.1086") && txt_tt.contains("^2"),
        "expected derived BR sub-equation AND ^2 product in TTTo2L2Nu text:\n{txt_tt}"
    );
    assert!(
        tex_tt.contains("3 \\times 0.1086") && tex_tt.contains("^{2}"),
        "expected derived BR sub-equation AND ^{{2}} product in TTTo2L2Nu LaTeX:\n{tex_tt}"
    );

    // 3. Generator matching schemes render lowercase (`mlm`, `fxfx`, `ckkw`, `none`), NEVER `Unknown` or `Mlm`!
    for (sample_name, expected_tag) in [
        ("DY_MLM", "matching=mlm"),
        ("DY_FxFx", "matching=fxfx"),
        ("DY_CKKW", "matching=ckkw"),
        ("DY_None", "matching=none"),
    ] {
        let rep = lock.payload.samples[sample_name]
            .explain(&lock, Some(&reg))
            .unwrap();
        let txt = rep.render_text();
        assert!(
            txt.contains(expected_tag),
            "{sample_name}: expected '{expected_tag}' in render_text:\n{txt}"
        );
        assert!(
            !txt.contains("matching=Unknown")
                && !txt.contains("matching=Mlm")
                && !txt.contains("matching=FxFx")
                && !txt.contains("matching=Ckkw")
                && !txt.contains("matching=None"),
            "{sample_name}: unexpected Debug/Unknown matching token in render_text:\n{txt}"
        );
    }

    // 4. EXACT vs OK precision label in `render_text()`:
    //    - bit-equal -> "(EXACT, rel_diff=0.00e0)"
    //    - within 1e-12 rel but not bit-equal -> "(OK, rel_diff=...)" with `check_exact == true`
    let rep_exact = lock.payload.samples["DY_MLM"]
        .explain(&lock, Some(&reg))
        .unwrap();
    assert!(rep_exact.check_exact);
    assert_eq!(
        rep_exact.check_recomputed.to_bits(),
        rep_exact.value.to_bits()
    );
    let txt_exact = rep_exact.render_text();
    assert!(
        txt_exact.contains("(EXACT, rel_diff=0.00e0)"),
        "expected EXACT label for bit-identical report:\n{txt_exact}"
    );

    let mut rep_ok = rep_exact.clone();
    rep_ok.value = rep_exact.check_recomputed * (1.0 + 1e-14);
    assert_ne!(rep_ok.check_recomputed.to_bits(), rep_ok.value.to_bits());
    assert!(rep_ok.check_exact);
    let txt_ok = rep_ok.render_text();
    assert!(
        txt_ok.contains("(OK, rel_diff=") && !txt_ok.contains("(EXACT"),
        "expected OK (not EXACT) label when rel_diff=1e-14 != 0 bits:\n{txt_ok}"
    );
}

#[test]
fn m13b_default_geometry_article_pdflatex_zero_overfull_hbox_over_10pt() {
    use hep_xsec::{build_ledger, plan_reweight, LedgerManifest, LedgerOptions};

    let mut reg = hep_xsec::bundled_registry().unwrap();
    let pchip_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "susy-m13b"
edition = "2026.01"
license = "CC-BY-4.0"
[[source]]
key = "SUSYM13B:2026"
arxiv = "2601.54321"
[[process]]
id = "gluino_pair"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", resum = "nnll", label = "NNLOapprox+NNLL" }
source = "SUSYM13B:2026"
symbol = '\sigma(pp \to \tilde{g}\tilde{g})'
unit = "fb"
axes = [{ name = "m_gluino", unit = "GeV", scale = "log" }]
interp = "pchip"
unc = { kind = "rel_percent", total_rule = "quadrature" }
columns = ["m_gluino", "xsec", "scale_down", "scale_up"]
points = [
  [1000.0, 380.0, 12.0, 10.0],
  [1400.0,  31.5, 13.0, 11.0],
  [1800.0,   3.4, 14.5, 12.0],
  [2200.0,   0.42, 16.0, 13.5],
]
[process.origin]
kind = "transcribed"
locator = "SUSYM13B Table 1"
printed = "grid"
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(pchip_pack).unwrap();

    let m1 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_22EE"
campaign = "Summer22EE"
dataset = "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22EENanoAODv12/NANOAODSIM"
process = "lhc-top:ttbar"
[[sample]]
name = "TTTo2L2Nu_22EE"
campaign = "Summer22EE"
dataset = "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22EENanoAODv12/NANOAODSIM"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
filter_eff = 0.95
[[sample]]
name = "ggF_125p25_Hgg"
sqrt_s_tev = 13.0
campaign = "Run2"
dataset = "/GluGluHToGG_M125p25/NANOAODSIM"
process = "lhc-higgs-wg@yr4:ggf"
params = { m_h = 125.25 }
br = ["lhc-higgs-wg@yr4:br_h_to_gamgam"]
filter_eff = 0.5
[[sample]]
name = "Gluino_1200"
sqrt_s_tev = 13.6
campaign = "Summer22EE"
dataset = "/SMS-T1tttt_mGluino-1200/NANOAODSIM"
process = "susy-m13b:gluino_pair"
params = { m_gluino = 1200.0 }
"#,
    )
    .unwrap();
    let m2 = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TTTo2L2Nu_22EE"
campaign = "Summer22EE"
dataset = "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22EENanoAODv12/NANOAODSIM"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
filter_eff = 0.98
"#,
    )
    .unwrap();
    let lock1 = build_lock(&m1, &reg, LockOptions::new()).unwrap().lock;
    let lock2 = build_lock(&m2, &reg, LockOptions::new()).unwrap().lock;

    let lm = LedgerManifest::from_toml_str(
        r#"
schema = "xsec-ledger/0"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
[[sample]]
name = "TTTo2L2Nu_22EE"
sum_gen_weights = 80000000.0
n_events_raw = 115000000
f_neg = 0.145
"#,
    )
    .unwrap();
    let ledger = build_ledger(&lm, &lock1, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;
    let rw_plan = plan_reweight(&lock1, &lock2, Some(&reg)).unwrap();

    let sha_note = format!(
        "verified against lock digest {} in canonical provenance appendix",
        lock1.lock_sha256
    );
    let rep_sha = ExplainReport::from_derivation(
        "DigestAnchoredSample_Run3Summer22EE",
        Some(13.6),
        Derivation::Literal {
            label: "sigma_ref_Run3Summer22EE".into(),
            unit_label: Some("pb".into()),
            value: 923.6,
            note: Some(sha_note),
        },
        None,
        BTreeMap::new(),
        None,
        BTreeMap::new(),
    )
    .unwrap();

    let reports = vec![
        lock1.payload.samples["TT_22EE"]
            .explain(&lock1, Some(&reg))
            .unwrap(),
        lock1.payload.samples["TTTo2L2Nu_22EE"]
            .explain(&lock1, Some(&reg))
            .unwrap(),
        lock1.payload.samples["ggF_125p25_Hgg"]
            .explain(&lock1, Some(&reg))
            .unwrap(),
        lock1.payload.samples["Gluino_1200"]
            .explain(&lock1, Some(&reg))
            .unwrap(),
        ledger
            .explain_sample("TTTo2L2Nu_22EE", &lock1, Some(&reg))
            .unwrap(),
        rw_plan
            .explain_sample("TTTo2L2Nu_22EE", Some(&lock1), Some(&lock2), Some(&reg))
            .unwrap(),
        rep_sha,
    ];

    let mut body = String::new();
    for rep in &reports {
        let tex = rep.render_latex();
        let app = rep.render_latex_appendix_block();
        assert_latex_has_no_bare_specials(&rep.title, &tex);
        assert!(
            tex.contains("p{0.41\\linewidth}") || !tex.contains("\\begin{tabular}"),
            "expected wrapped p{{0.41\\linewidth}} Origin column in tabular for {}:\n{tex}",
            rep.title
        );
        body.push_str(&tex);
        body.push_str("\n\n");
        body.push_str(&app);
        body.push_str("\n\n");
    }

    // Verify 64-hex SHA digest is broken with `\allowbreak{}` rather than a single unbreakable 64-char `\texttt`.
    assert!(
        body.contains("\\allowbreak{}"),
        "expected wrappable \\allowbreak{{}} for 64-hex SHA in LaTeX body"
    );

    let has_pdflatex = Command::new("pdflatex")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if has_pdflatex {
        let tmp_dir =
            std::env::temp_dir().join(format!("hep_xsec_m13b_pdflatex_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let _guard = TempDirGuard(tmp_dir.clone());
        // Pure default-geometry `\documentclass{article}` (NO `geometry` package!).
        let doc = format!(
            concat!(
                "\\documentclass{{article}}\n",
                "\\usepackage{{amsmath}}\n",
                "\\usepackage{{booktabs}}\n",
                "\\begin{{document}}\n",
                "{}\n",
                "\\end{{document}}\n"
            ),
            body
        );
        fs::write(tmp_dir.join("m13b.tex"), &doc).unwrap();
        let out = Command::new("pdflatex")
            .args(["-interaction=nonstopmode", "-halt-on-error", "m13b.tex"])
            .current_dir(&tmp_dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "pdflatex failed on M13b default-geometry article:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let log = fs::read_to_string(tmp_dir.join("m13b.log")).unwrap();
        let mut offenders = Vec::new();
        for line in log.lines() {
            if let Some(rest) = line.strip_prefix("Overfull \\hbox (") {
                if let Some(pt_str) = rest.split("pt too wide)").next() {
                    if let Ok(pts) = pt_str.trim().parse::<f64>() {
                        if pts > 10.0 {
                            offenders.push(format!("{pts:.2}pt: {line}"));
                        }
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "M13b default-geometry pdflatex had Overfull \\hbox > 10 pt:\n{}\n--- TEX ---\n{}",
            offenders.join("\n"),
            doc
        );
    }
}

#[test]
fn v03_explain_mc_stat_traces_primary_papers_signed_weights_and_clean_latex() {
    use hep_xsec::{build_ledger, LedgerManifest, LedgerOptions};

    let mut reg = hep_xsec::bundled_registry().unwrap();
    let signed_pack = Pack::from_toml_str(
        r#"
schema = "xsec-pack/0"
id = "mcstat-signed"
edition = "2026.01"
license = "CC-BY-4.0"
[[source]]
key = "SignedMCStat:2026"
doi = "10.1000/signed.mcstat"
kind = "paper"
[[process]]
id = "int_neg"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "SignedMCStat:2026"
origin = { kind = "transcribed", locator = "Table 1", printed = "-2.0 pb" }
symbol = '\sigma_{\mathrm{int}}'
unit = "pb"
signed = true
value = -2.0
"#,
        |_| None,
    )
    .unwrap();
    reg.mount(signed_pack).unwrap();

    let analysis = AnalysisManifest::from_toml_str(
        r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_2L_MCStat"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSec", matching = "none" }
[[sample]]
name = "Int_Signed_MCStat"
campaign = "Summer22EE"
process = "mcstat-signed:int_neg"
"#,
    )
    .unwrap();
    let lock = build_lock(&analysis, &reg, LockOptions::new())
        .unwrap()
        .lock;

    let l_manifest = LedgerManifest::from_toml_str(&format!(
        r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
[eras.Summer22EE]
lumi = 26.67
unit = "inv_fb"
[[sample]]
name = "TT_2L_MCStat"
sum_gen_weights = 5000000.0
sum_gen_weights_sq = 6250000.0
n_events_raw = 8000000
f_neg = 0.18
[[sample]]
name = "Int_Signed_MCStat"
sum_gen_weights = 40000.0
sum_gen_weights_sq = 80000.0
n_events_raw = 100000
f_neg = 0.30
signed_norm_policy = "algebraic_signed"
"#,
        lock.lock_sha256
    ))
    .unwrap();
    let ledger = build_ledger(&l_manifest, &lock, Some(&reg), LedgerOptions::new())
        .unwrap()
        .ledger;

    // 1. Positive sample with BR^2: traces back to Czakon:2013goa + PDG:2024 + N_eff note + exact recompute!
    let rep_tt = ledger
        .explain_mc_stat("TT_2L_MCStat", Some(&lock), Some(&reg))
        .unwrap();
    assert_recomputes_accurately("TT_2L_MCStat explain_mc_stat", &rep_tt, 1e-12);
    let txt_tt = rep_tt.render_text();
    assert!(txt_tt.contains("Czakon:2013goa"));
    assert!(txt_tt.contains("PDG:2024"));
    assert!(txt_tt.contains("N_eff = (sum_w)^2 / sum_w2 = 4000000"));
    assert_latex_has_no_bare_specials("TT_2L_MCStat explain_mc_stat", &rep_tt.render_latex());

    // 2. Signed negative-weight sample (`w_lumi < 0`): `explain_mc_stat` uses `|w_lumi|` and recomputes
    //    positive `sigma_stat(Y)` bit-closely while still tracing back to `SignedMCStat:2026`!
    let rep_int = ledger
        .explain_mc_stat("Int_Signed_MCStat", Some(&lock), Some(&reg))
        .unwrap();
    assert!(rep_int.value > 0.0);
    assert_recomputes_accurately("Int_Signed_MCStat explain_mc_stat", &rep_int, 1e-12);
    let txt_int = rep_int.render_text();
    assert!(txt_int.contains("SignedMCStat:2026"));
    assert!(txt_int.contains("sgn(w_lumi)"));
    assert!(txt_int.contains("N_eff = (sum_w)^2 / sum_w2 = 20000"));
    assert_latex_has_no_bare_specials("Int_Signed_MCStat explain_mc_stat", &rep_int.render_latex());
}
