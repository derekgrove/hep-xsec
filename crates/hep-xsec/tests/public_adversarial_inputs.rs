//! Hostile and degenerate inputs: damaged documents, impossible grids, zero and negative
//! uncertainties, units at the edge of `f64`, forged lockfiles, and odd command lines.
//!
//! Every input here must give a typed error or a correct result. None may panic, exhaust memory,
//! or be accepted with a value that differs from what was written.

use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::export::{
    build_combine_from_lock, export_bibtex, export_combine_datacard, export_table, CombineOptions,
    LatexOptions, LatexTableFormat,
};
use hep_xsec::import::{
    audit_table_against_lock, check_table_str, import_susy_wg_json, parse_xsdb_json, GenXSecReport,
    PmgDatabase, SusyWgFormat, TableAuditStatus, TableFormat,
};
use hep_xsec::{
    build_ledger, build_lock, bundled_registry, plan_reweight, sanitize_nuisance_token,
    AnalysisManifest, AsymRel, AxisScale, AxisSpec, CrossSection, Derivation, DiscreteGrid, Grid1D,
    GridDatum, InterpMethod, LedgerManifest, LedgerOptions, LockFile, LockOptions, LumiUnit,
    Luminosity, NormLedger, Pack, PackRegistry, ProcessSumTerm, ProvenanceSumTerm, RectilinearGrid,
    ReweightPlan, SqrtSGeV, TheoryUnc, TotalRule, UncComponent, XsecError, XsecUnit,
};
use serde_json::{json, Value};

const MANIFEST: &str = r#"
schema = "xsec-analysis/0"

[[sample]]
name = "TT_2L"
dataset = "/TTto2L2Nu/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
sqrt_s_tev = 13.6
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggF_offnode"
dataset = "/GluGluHto2B/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
sqrt_s_tev = 13.6
process = "lhc-higgs-wg@r5-2026:ggf"
params = { m_h = 125.13 }
generator = { xsec_pb = 52.1, source = "GenXSecAnalyzer", matching = "none" }
"#;

const LEDGER: &str = r#"
schema = "xsec-ledger/0"

[eras.Summer22]
lumi = 7.98
unit = "inv_fb"

[[sample]]
name = "TT_2L"
sum_gen_weights = 9000000.0
n_events_raw = 10000000
f_neg = 0.05

[[sample]]
name = "ggF_offnode"
sum_gen_weights = 500000.0
n_events_raw = 500000
f_neg = 0.0
"#;

const PACK: &str = r#"
schema = "xsec-pack/0"
id = "toy"
edition = "1"
license = "CC0-1.0"

[[source]]
key = "Toy:1"
url = "https://example.org"

[[process]]
id = "signal"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
ew = "none"
includes = []
source = "Toy:1"
inputs = { pdf = "PDF4LHC21", m_top = 172.5 }
unit = "pb"
value = 2.5
unc = { kind = "rel", total_rule = "quadrature", scale = { down = 0.03, up = 0.02 } }
"#;

/// A registry, a lockfile, and what can be derived from it.
struct Documents {
    registry: PackRegistry,
    lock: LockFile,
    ledger: NormLedger,
    plan: ReweightPlan,
}

fn documents() -> Documents {
    let registry = bundled_registry().unwrap();
    let lock_from = |manifest: &str| {
        let manifest = AnalysisManifest::from_toml_str(manifest).unwrap();
        let built = build_lock(&manifest, &registry, LockOptions::default()).unwrap();
        built.lock
    };
    let lock = lock_from(MANIFEST);
    let newer = lock_from(&MANIFEST.replace("125.13", "125.21"));
    let manifest = LedgerManifest::from_toml_str(LEDGER).unwrap();
    let ledger = build_ledger(&manifest, &lock, Some(&registry), LedgerOptions::default());
    Documents {
        ledger: ledger.unwrap().ledger,
        plan: plan_reweight(&lock, &newer, Some(&registry)).unwrap(),
        lock,
        registry,
    }
}

/// Small deterministic generator (SplitMix64), so that a failure can be reproduced.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (mixed ^ (mixed >> 31)) as usize % bound
    }

    /// Replace, remove, or duplicate a short stretch of `text`.
    fn damage(&mut self, text: &str) -> String {
        const JUNK: [&str; 24] = [
            "",
            "",
            "0",
            "-1",
            "-0.0",
            "1e999",
            "1e-999",
            "nan",
            "inf",
            "null",
            "true",
            "[]",
            "{}",
            "\"",
            ",",
            ":",
            "]",
            "}",
            "\n",
            "\t",
            "é",
            "e\u{301}",
            "\0",
            "99999999999999999999999",
        ];
        let mut chars: Vec<char> = text.chars().collect();
        for _ in 0..=self.below(3) {
            let start = self.below(chars.len().max(1)).min(chars.len());
            let end = (start + self.below(9)).min(chars.len());
            let stretch: Vec<char> = chars[start..end].to_vec();
            let junk = JUNK[self.below(JUNK.len())].chars();
            if self.below(4) == 0 {
                chars.splice(start..start, stretch);
            } else {
                chars.splice(start..end, junk);
            }
        }
        if self.below(12) == 0 {
            chars.truncate(self.below(chars.len().max(1)));
        }
        chars.into_iter().collect()
    }
}

fn params(pairs: &[(&str, f64)]) -> BTreeMap<String, f64> {
    let owned = pairs.iter().map(|(name, value)| (name.to_string(), *value));
    owned.collect()
}

fn axis(name: &str, scale: AxisScale) -> AxisSpec {
    AxisSpec {
        name: name.to_string(),
        unit: Some("GeV".to_string()),
        scale,
    }
}

fn component(down: f64, up: f64, tag: Option<&str>) -> UncComponent {
    UncComponent::new(down, up, tag.map(str::to_string)).unwrap()
}

fn quadrature(components: &[(&str, UncComponent)]) -> TheoryUnc {
    let owned = components
        .iter()
        .map(|(name, c)| (name.to_string(), c.clone()));
    TheoryUnc::new(TotalRule::Quadrature, None, owned.collect()).unwrap()
}

fn datum(pb: f64) -> GridDatum {
    GridDatum {
        xsec: CrossSection::from_pb(pb).unwrap(),
        unc: quadrature(&[("scale", component(0.1, 0.2, None))]),
    }
}

// ============================================================================
// Damaged documents
// ============================================================================

/// Parsing damaged text gives an error or a document that survives being written and read again.
#[test]
fn randomly_damaged_documents_never_panic_and_accepted_ones_round_trip() {
    let docs = documents();
    let lock = docs.lock.to_pretty_json().unwrap();
    let ledger = docs.ledger.to_pretty_json().unwrap();
    let plan = docs.plan.to_canonical_json().unwrap();
    let mut random = Random(1);
    let mut accepted = 0;

    for _ in 0..150 {
        if let Ok(lock) = LockFile::from_json_str(&random.damage(&lock)) {
            let text = lock.to_canonical_json().unwrap();
            assert_eq!(LockFile::from_json_str(&text).unwrap(), lock);
            assert_eq!(lock.lock_sha256, docs.lock.lock_sha256);
            accepted += 1;
        }
        if let Ok(ledger) = NormLedger::from_json_str(&random.damage(&ledger)) {
            assert_eq!(ledger.ledger_sha256, docs.ledger.ledger_sha256);
            accepted += 1;
        }
        if let Ok(plan) = ReweightPlan::from_json_str(&random.damage(&plan)) {
            assert_eq!(plan.payload, docs.plan.payload);
            accepted += 1;
        }
    }
    // Damage to whitespace alone is harmless, so some documents must survive.
    assert!(accepted > 0);

    let mut accepted_packs = 0;
    for _ in 0..400 {
        if let Ok(manifest) = AnalysisManifest::from_toml_str(&random.damage(MANIFEST)) {
            let built = build_lock(&manifest, &docs.registry, LockOptions::default());
            if let Ok(built) = built {
                let text = built.lock.to_canonical_json().unwrap();
                assert_eq!(LockFile::from_json_str(&text).unwrap(), built.lock);
            }
        }
        if let Ok(manifest) = LedgerManifest::from_toml_str(&random.damage(LEDGER)) {
            let options = LedgerOptions::default();
            let built = build_ledger(&manifest, &docs.lock, Some(&docs.registry), options);
            if let Ok(built) = built {
                let text = built.ledger.to_canonical_json().unwrap();
                assert_eq!(NormLedger::from_json_str(&text).unwrap(), built.ledger);
            }
        }
        if let Ok(pack) = Pack::from_toml_str(&random.damage(PACK), |_| None) {
            for process in &pack.processes {
                let xsec = process.evaluate(&BTreeMap::new()).unwrap().xsec;
                assert!(xsec.pb().is_finite());
            }
            accepted_packs += 1;
        }
    }
    assert!((20..380).contains(&accepted_packs), "{accepted_packs}");
}

/// Every pack produced by an importer must parse cleanly through `Pack::from_toml_str`.
#[test]
fn randomly_damaged_imports_never_panic_and_give_loadable_packs() {
    const SUSY: &str = include_str!("fixtures/susy_wg_fuenf_2d_noparams.json");
    const HEPI: &str = include_str!("fixtures/susy_wg_hepi.json");
    const XSDB: &str = include_str!("fixtures/xsdb_synthetic_defects.json");
    const PMG: &str = include_str!("fixtures/pmg_synthetic_campaigns.txt");
    const LOG: &str = include_str!("fixtures/genxsec_multi_block.log");
    const CSV: &str = include_str!("fixtures/table_synthetic_qcdb.csv");
    const JSON: &str = include_str!("fixtures/table_synthetic_samples.json");
    let lock = documents().lock;
    let mut random = Random(2);

    for _ in 0..250 {
        for source in [SUSY, HEPI] {
            let text = random.damage(source);
            if let Ok(out) = import_susy_wg_json(&text, "p", "1", 13.6, SusyWgFormat::Auto) {
                let table = |name: &str| out.tables.get(name).map(String::as_str);
                Pack::from_toml_str(&out.pack_toml, table).unwrap();
            }
        }
        if let Ok(report) = parse_xsdb_json(&random.damage(XSDB)) {
            if let Ok(toml) = report.to_pack_toml("p", "1", 13.6) {
                Pack::from_toml_str(&toml, |_| None).unwrap();
            }
        }
        if let Ok(database) = PmgDatabase::parse_str(&random.damage(PMG)) {
            if let Ok(toml) = database.to_pack_toml("p", "1", 13.6, "PMG:1") {
                Pack::from_toml_str(&toml, |_| None).unwrap();
            }
        }
        if let Ok(report) = GenXSecReport::parse_str(&random.damage(LOG)) {
            let after_filter = report.after_filter_pb;
            assert!(after_filter.is_none_or(f64::is_finite), "{report:?}");
        }
        for (source, format) in [(CSV, TableFormat::Csv), (JSON, TableFormat::Json)] {
            let text = random.damage(source);
            if let Ok(report) = check_table_str(&text, format) {
                serde_json::from_str::<Value>(&report.to_json_pretty().unwrap()).unwrap();
            }
            if let Ok(report) = audit_table_against_lock(&text, format, &lock, 1e-3) {
                assert!(!report.to_text().is_empty());
            }
        }
    }
}

#[test]
fn empty_and_wrong_shape_inputs_are_errors() {
    for text in [
        "",
        " ",
        "null",
        "[]",
        "{}",
        "42",
        "\"text\"",
        "{",
        "\u{feff}{}",
    ] {
        assert!(LockFile::from_json_str(text).is_err(), "lock {text:?}");
        assert!(NormLedger::from_json_str(text).is_err(), "ledger {text:?}");
        assert!(ReweightPlan::from_json_str(text).is_err(), "plan {text:?}");
        for format in [
            SusyWgFormat::Auto,
            SusyWgFormat::Fuenfundachtzig,
            SusyWgFormat::Hepi,
        ] {
            let imported = import_susy_wg_json(text, "p", "1", 13.6, format);
            assert!(imported.is_err(), "SUSY-WG {text:?} {format:?}");
        }
    }
    for text in [
        "",
        "no cross section here",
        "final cross section = nan +- 1 pb",
    ] {
        assert!(GenXSecReport::parse_str(text).is_err(), "GenXSec {text:?}");
    }
}

/// JSON nested deeper than the parser allows is refused instead of overflowing the stack.
#[test]
fn deeply_nested_json_is_refused() {
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let hidden = format!("{{\"schema\":\"xsec-lock/0\",\"meta\":{{\"x\":{deep}}}}}");
    for text in [&deep, &hidden] {
        assert!(LockFile::from_json_str(text).is_err());
        assert!(NormLedger::from_json_str(text).is_err());
        assert!(ReweightPlan::from_json_str(text).is_err());
        assert!(parse_xsdb_json(text).is_err());
        assert!(check_table_str(text, TableFormat::Json).is_err());
        assert!(import_susy_wg_json(text, "p", "1", 13.6, SusyWgFormat::Auto).is_err());
    }
}

#[test]
fn non_finite_numbers_in_toml_are_reported_with_their_key() {
    for (bad, shown) in [("nan", "NaN"), ("inf", "inf"), ("-inf", "-inf")] {
        let manifest = MANIFEST.replace("xsec_pb = 97.5", &format!("xsec_pb = {bad}"));
        let err = AnalysisManifest::from_toml_str(&manifest)
            .unwrap_err()
            .to_string();
        assert!(err.contains(&format!("({shown})")), "{err}");
        assert!(err.contains("'sample[0].generator.xsec_pb'"), "{err}");

        let ledger = LEDGER.replace("f_neg = 0.05", &format!("f_neg = {bad}"));
        let err = LedgerManifest::from_toml_str(&ledger)
            .unwrap_err()
            .to_string();
        assert!(err.contains("'sample[0].f_neg'"), "{err}");

        let pack = PACK.replace("up = 0.02", &format!("up = {bad}"));
        let err = Pack::from_toml_str(&pack, |_| None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("'process[0].unc.scale.up'"), "{err}");
    }
}

#[test]
fn malformed_importer_rows_are_errors_or_marked_unusable() {
    let header = "dataset_number physics_short crossSection genFiltEff kFactor relUncertUP \
                  relUncertDOWN generator_name etag\n";
    for row in [
        "410470 tt nan 0.5 1.1 0.04 -0.05 Gen e1",
        "410470 tt 730 0 1.1 0.04 -0.05 Gen e1",
        "410470 tt 1e308 0.9 1e10 0.04 -0.05 Gen e1",
    ] {
        let parsed = PmgDatabase::parse_str(&format!("{header}{row}\n"));
        let usable = parsed.is_ok_and(|db| db.rows().any(|row| row.sample_xsec().is_ok()));
        assert!(!usable, "{row}");
    }
    // Negative values are interference terms, and stay marked as such.
    let row = "410470 tt -730 0.5 1.1 0.04 -0.05 Gen e1";
    let database = PmgDatabase::parse_str(&format!("{header}{row}\n")).unwrap();
    let xsec = database.rows().next().unwrap().sample_xsec().unwrap();
    assert!(xsec.is_signed() && xsec.pb() < 0.0);

    for value in [
        "\"nan\"",
        "\"inf\"",
        "\"1e999\"",
        "-5",
        "0",
        "null",
        "\"abc\"",
        "[]",
    ] {
        let text =
            format!(r#"[{{"process_name": "P", "cross_section": {value}, "energy": 13.6}}]"#);
        if let Ok(report) = parse_xsdb_json(&text) {
            assert!(report.resolve_unique("P", None).is_err(), "{value}");
        }
    }

    for point in [
        r#"{"xsec_pb": -1.0}"#,
        r#"{"xsec_pb": 0}"#,
        r#"{"xsec_pb": "x"}"#,
        r#"{"unc_up_pb": 1.0}"#,
    ] {
        let text =
            format!(r#"{{"process_id": "q", "parameters": [["m"]], "data": {{"100": {point}}}}}"#);
        let imported = import_susy_wg_json(&text, "p", "1", 13.6, SusyWgFormat::Auto);
        assert!(imported.is_err(), "{point}");
    }
}

// ============================================================================
// Interpolation grids
// ============================================================================

#[test]
fn one_dimensional_grids_reject_bad_nodes() {
    let build = |xs: &[f64], scale| {
        let data = xs.iter().map(|_| datum(1.0)).collect();
        Grid1D::new(axis("m", scale), InterpMethod::Pchip, xs.to_vec(), data)
    };
    for (xs, scale, reason) in [
        (vec![], AxisScale::Linear, "non-empty"),
        (vec![100.0, 100.0], AxisScale::Linear, "strictly increasing"),
        (vec![-0.0, 0.0], AxisScale::Linear, "strictly increasing"),
        (vec![200.0, 100.0], AxisScale::Linear, "strictly increasing"),
        (
            vec![100.0, f64::NAN, 300.0],
            AxisScale::Linear,
            "non-finite",
        ),
        (vec![100.0, f64::INFINITY], AxisScale::Linear, "non-finite"),
        (
            vec![f64::NEG_INFINITY, 1.0],
            AxisScale::Linear,
            "non-finite",
        ),
        (vec![0.0, 1.0], AxisScale::Log, "non-positive"),
        (vec![-5.0, 1.0], AxisScale::Log, "non-positive"),
    ] {
        let err = build(&xs, scale).unwrap_err();
        assert!(matches!(err, XsecError::NonMonotonicAxis { .. }), "{xs:?}");
        assert!(err.to_string().contains(reason), "{xs:?}: {err}");
    }
    let unequal = Grid1D::new(
        axis("m", AxisScale::Linear),
        InterpMethod::Linear,
        vec![1.0, 2.0],
        vec![datum(1.0)],
    );
    assert!(unequal.is_err());
}

#[test]
fn one_dimensional_queries_stay_inside_the_table() {
    let xs = vec![100.0, 200.0, 300.0, 400.0];
    let data = vec![datum(8.0), datum(4.0), datum(4.0), datum(1.0)];
    for interp in [
        InterpMethod::Linear,
        InterpMethod::Pchip,
        InterpMethod::None,
    ] {
        let grid = Grid1D::new(
            axis("m", AxisScale::Linear),
            interp,
            xs.clone(),
            data.clone(),
        );
        let grid = grid.unwrap();
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            99.0,
            401.0,
            -100.0,
        ] {
            assert!(grid.eval("p", bad).is_err(), "{interp:?} at {bad}");
        }
        for (x, node) in xs.iter().zip(&data) {
            let result = grid.eval("p", *x).unwrap();
            assert!(result.exact_node);
            assert_eq!(result.xsec.pb().to_bits(), node.xsec.pb().to_bits());
        }
        if interp == InterpMethod::None {
            assert!(grid.eval("p", 150.0).is_err());
            continue;
        }
        // A flat stretch stays flat, and no curve leaves the range of its neighbors.
        for step in 1..100 {
            let x = 100.0 + 3.0 * f64::from(step);
            let below = xs.partition_point(|&node| node <= x) - 1;
            let (high, low) = (data[below].xsec.pb(), data[below + 1].xsec.pb());
            let pb = grid.eval("p", x).unwrap().xsec.pb();
            assert!(pb <= high * (1.0 + 1e-12), "{interp:?} at {x}: {pb}");
            assert!(pb >= low * (1.0 - 1e-12), "{interp:?} at {x}: {pb}");
        }
    }
}

/// Reference values are from `scipy.interpolate.PchipInterpolator` (SciPy 1.18.1) in `ln(sigma)`.
#[test]
fn pchip_matches_scipy_on_unevenly_spaced_nodes() {
    let xs = vec![100.0, 150.0, 175.0, 300.0, 310.0, 500.0];
    let data = [50.0, 20.0, 19.0, 1.5, 1.4, 0.01].map(datum).to_vec();
    let queries = [110.0, 160.0, 200.0, 305.0, 400.0, 499.0];
    let linear_axis = [
        37.918181247505714,
        19.551378103933352,
        14.383096017852957,
        1.4495947294742446,
        0.30724549842306587,
        0.010450445174395242,
    ];
    let log_axis = [
        36.197343333525616,
        19.556645691352568,
        13.180472381192375,
        1.4506873480135651,
        0.24699619313632165,
        0.010367112164432193,
    ];
    for (scale, expected) in [(AxisScale::Linear, linear_axis), (AxisScale::Log, log_axis)] {
        let pchip = InterpMethod::Pchip;
        let grid = Grid1D::new(axis("m", scale), pchip, xs.clone(), data.clone()).unwrap();
        for (x, reference) in queries.into_iter().zip(expected) {
            let pb = grid.eval("p", x).unwrap().xsec.pb();
            let difference = (pb / reference - 1.0).abs();
            assert!(difference < 1e-12, "{scale:?} at {x}: {pb} != {reference}");
        }
    }
}

/// Rounding in the last digits still finds a node; a real difference in mass does not.
#[test]
fn only_rounding_differences_snap_to_a_node() {
    let nodes = [500.0, 1000.0, 1500.0];
    let data = nodes.map(datum).to_vec();
    let linear = AxisScale::Linear;
    let grid = Grid1D::new(
        axis("m", linear),
        InterpMethod::Linear,
        nodes.to_vec(),
        data,
    );
    let grid = grid.unwrap();
    for (offset, snaps) in [(5e-13, true), (-5e-13, true), (2e-12, false), (1e-9, false)] {
        let result = grid.eval("p", 1000.0 * (1.0 + offset)).unwrap();
        assert_eq!(result.exact_node, snaps, "{offset}");
        assert_eq!(result.xsec.pb() == 1000.0, snaps, "{offset}");
    }

    // Two nodes closer together than the tolerance stay distinct.
    let close = [1000.0, 1000.0 + 4e-10];
    let data = vec![datum(1.0), datum(2.0)];
    let grid = Grid1D::new(axis("m", linear), InterpMethod::None, close.to_vec(), data).unwrap();
    assert_eq!(grid.eval("p", close[0]).unwrap().xsec.pb(), 1.0);
    assert_eq!(grid.eval("p", close[1]).unwrap().xsec.pb(), 2.0);
    assert!(grid.eval("p", 1000.0 + 2e-10).is_err());
}

#[test]
fn multidimensional_grids_reject_bad_points_and_queries() {
    let axes = || vec![axis("x", AxisScale::Linear), axis("y", AxisScale::Linear)];
    let build = |points: &[(Vec<f64>, GridDatum)]| {
        RectilinearGrid::try_from_points("p", axes(), InterpMethod::Linear, points)
    };
    let point = |x: f64, y: f64| (vec![x, y], datum(1.0));
    for (points, reason) in [
        (vec![], "at least one point"),
        (vec![point(1.0, 1.0), point(1.0, 1.0)], "duplicate"),
        (vec![point(0.0, 1.0), point(-0.0, 1.0)], "duplicate"),
        (vec![point(1.0, f64::NAN)], "finite"),
        (vec![point(f64::INFINITY, 1.0)], "finite"),
        (vec![(vec![1.0], datum(1.0))], "coordinate count"),
    ] {
        let err = build(&points).unwrap_err().to_string();
        assert!(err.contains(reason), "{err}");
    }
    let duplicate = [point(1.0, 1.0), point(1.0, 1.0)];
    assert!(DiscreteGrid::from_points("p", axes(), &duplicate).is_err());

    // One corner of the unit square is missing.
    let grid = build(&[point(0.0, 0.0), point(0.0, 1.0), point(1.0, 0.0)]).unwrap();
    assert!(!grid.is_complete_tensor());
    let eval = |pairs: &[(&str, f64)]| grid.eval("p", &params(pairs));
    assert!(eval(&[("x", 0.0), ("y", 1.0)]).unwrap().exact_node);
    assert!(!eval(&[("x", 0.0), ("y", 0.5)]).unwrap().exact_node);
    for query in [
        vec![("x", 1.0), ("y", 1.0)],
        vec![("x", 0.5), ("y", 0.5)],
        vec![("x", f64::NAN), ("y", 0.0)],
        vec![("x", 2.0), ("y", 0.0)],
        vec![("x", 0.0)],
        vec![("x", 0.0), ("y", 0.0), ("z", 0.0)],
    ] {
        assert!(eval(&query).is_err(), "{query:?}");
    }
}

/// 300 points that share no coordinate would span 300^6 cells.
#[test]
fn scattered_points_do_not_allocate_a_dense_tensor() {
    let names = ["a", "b", "c", "d", "e", "f"];
    let axes = || names.map(|name| axis(name, AxisScale::Linear)).to_vec();
    let points: Vec<_> = (0..300)
        .map(|i| (vec![f64::from(i); names.len()], datum(1.0)))
        .collect();
    let err = RectilinearGrid::try_from_points("p", axes(), InterpMethod::Linear, &points);
    let err = err.unwrap_err().to_string();
    assert!(err.contains("interp = \"none\""), "{err}");

    let discrete = DiscreteGrid::from_points("p", axes(), &points).unwrap();
    let at_node = names.map(|name| (name, 7.0));
    assert!(discrete.eval("p", &params(&at_node)).unwrap().exact_node);
}

// ============================================================================
// Uncertainties
// ============================================================================

#[test]
fn uncertainty_magnitudes_are_finite_and_not_negative() {
    for bad in [
        -0.1,
        -f64::MIN_POSITIVE,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        assert!(AsymRel::new(bad, 0.1).is_err(), "down {bad}");
        assert!(AsymRel::new(0.1, bad).is_err(), "up {bad}");
        assert!(
            UncComponent::new(bad, 0.1, None).is_err(),
            "component {bad}"
        );
    }
    for zero in [0.0, -0.0] {
        let rel = AsymRel::new(zero, zero).unwrap();
        assert_eq!((rel.down, rel.up), (0.0, 0.0));
    }
    assert!(UncComponent::new(0.1, 0.1, Some(" ".to_string())).is_err());

    let none = quadrature(&[]).total().unwrap();
    assert_eq!((none.down, none.up), (0.0, 0.0));
    // The squares of these magnitudes overflow or underflow, but their total does not.
    for (size, expected) in [(1e200, 5e200), (1e-200, 5e-200)] {
        let parts = [
            ("a", component(3.0 * size, 0.0, None)),
            ("b", component(4.0 * size, 0.0, None)),
        ];
        if let Ok(total) = quadrature(&parts).total() {
            let agrees = (total.down - expected).abs() <= 1e-12 * expected;
            assert!(agrees || total.down == 0.0, "{size}: {total:?}");
        }
    }
}

/// `up` is the size of the change when the nuisance moves up. Correlated terms of opposite sign
/// cancel in it, and it is relative to the size of the sum.
#[test]
fn correlated_terms_of_opposite_sign_cancel_when_summed() {
    let shared = |down, up| quadrature(&[("scale", component(down, up, Some("p:scale")))]);
    let (signal, same, opposing) = (shared(0.04, 0.10), shared(0.04, 0.10), shared(0.0, 0.5));
    let pb = |value| CrossSection::from_unit_signed(value, XsecUnit::Pb).unwrap();
    let sum = |terms: &[(f64, &TheoryUnc)]| {
        let terms: Vec<_> = terms
            .iter()
            .map(|(value, unc)| ProcessSumTerm {
                pack_id: "p",
                xsec: pb(*value),
                unc,
            })
            .collect();
        TheoryUnc::sum_processes(&terms, &BTreeSet::new())
    };
    for (terms, value, down, up) in [
        (vec![(-2.0, &same)], -2.0, 0.04, 0.10),
        (vec![(10.0, &signal), (-2.0, &same)], 8.0, 0.04, 0.10),
        (vec![(1.0, &signal), (-10.0, &same)], -9.0, 0.04, 0.10),
        (vec![(10.0, &signal), (-2.0, &opposing)], 8.0, 0.05, 0.0),
    ] {
        let (xsec, unc) = sum(&terms).unwrap();
        let total = unc.total().unwrap();
        assert_eq!(xsec.pb(), value);
        assert!((total.down - down).abs() < 1e-12, "{value}: {total:?}");
        assert!((total.up - up).abs() < 1e-12, "{value}: {total:?}");
    }
    // Nothing is left to express a relative uncertainty in.
    assert!(sum(&[(10.0, &signal), (-10.0, &same)]).is_err());
    assert!(sum(&[]).is_err());
}

/// A component whose terms carry different tags is split into one per tag. The new names must not
/// overwrite a component that is already called that.
#[test]
fn summing_never_drops_a_component_whose_name_is_taken() {
    let sizes = [0.03, 0.04, 0.12];
    let tagged = |size, tag| component(size, size, Some(tag));
    let taken = format!("scale__{}", sanitize_nuisance_token("p:b"));
    let first = quadrature(&[("scale", tagged(sizes[0], "p:a"))]);
    let second = quadrature(&[
        ("scale", tagged(sizes[1], "p:b")),
        (&taken, tagged(sizes[2], "p:c")),
    ]);
    let terms = [&first, &second].map(|unc| ProcessSumTerm {
        pack_id: "p",
        xsec: CrossSection::from_pb(1.0).unwrap(),
        unc,
    });
    let (_, sum) = TheoryUnc::sum_processes(&terms, &BTreeSet::new()).unwrap();
    assert_eq!(sum.components.len(), 3, "{:?}", sum.components.keys());

    // Each source moves half of the sum, and the three are independent.
    let sum_of_squares: f64 = sizes.iter().map(|size| size * size).sum();
    let expected = 0.5 * sum_of_squares.sqrt();
    let total = sum.total().unwrap();
    assert!((total.up - expected).abs() < 1e-12, "{total:?} {expected}");
}

/// Reject duplicate columns and grids that declare more than one value column.
#[test]
fn ambiguous_grid_columns_are_refused() {
    let load = |columns: &str| {
        let count = columns.split(',').count();
        let quoted: Vec<_> = columns.split(',').map(|name| format!("{name:?}")).collect();
        let row = |mass: f64| format!("[{mass:?}{}]", ", 0.5".repeat(count - 1));
        let grid = format!(
            "axes = [{{ name = \"m\", unit = \"GeV\", scale = \"linear\" }}]\ninterp = \"linear\"\n\
             columns = [{}]\npoints = [{}, {}]\nunc = {{ kind = \"rel\", total_rule = \"quadrature\" }}",
            quoted.join(", "),
            row(100.0),
            row(200.0),
        );
        let pack = PACK.split_once("value = 2.5").unwrap().0;
        Pack::from_toml_str(&format!("{pack}{grid}\n"), |_| None)
    };
    load("m,xsec,scale").unwrap();
    for (columns, reason) in [
        ("m,xsec,xsec", "more than one column 'xsec'"),
        ("m,m,xsec", "more than one column 'm'"),
        ("m,xsec,scale,scale", "more than one column 'scale'"),
        ("m,xsec,value", "more than one 'xsec' / 'br' / 'value'"),
        ("m,scale", "missing 'xsec' / 'br' / 'value'"),
    ] {
        let err = load(columns).unwrap_err().to_string();
        assert!(err.contains(reason), "{columns}: {err}");
    }
}

/// Audit one-sided uncertainty columns in CSV and JSON with identical precedence over `unc`.
#[test]
fn one_sided_uncertainty_columns_are_audited() {
    let lock = documents().lock;
    let sample = &lock.payload.samples["TT_2L"];
    let pb = sample.xsec_pb.unwrap();
    let lock_unc = sample.unc.as_ref().unwrap().total().unwrap();

    for column in ["unc_up", "unc_down"] {
        let csv = format!("sample,xsec_pb,{column}\nTT_2L,{pb},0.9\n");
        let json = format!(r#"{{"TT_2L": {{"xsec_pb": {pb}, "{column}": 0.9}}}}"#);
        for (text, format) in [(csv, TableFormat::Csv), (json, TableFormat::Json)] {
            let report = audit_table_against_lock(&text, format, &lock, 1e-6).unwrap();
            let row = report.rows.iter().find(|row| row.name == "TT_2L").unwrap();
            assert_eq!(row.status, TableAuditStatus::UncDrift, "{text}");
        }
    }

    // When both a one-sided column (`unc_up` or `unc_down`) and a symmetric `unc` column are
    // present, a populated one-sided value must not be overwritten by `unc`, matching JSON.
    // When the one-sided cell is blank on a row, both CSV and JSON fall back to `unc`.
    for (column, lock_side) in [("unc_up", lock_unc.up), ("unc_down", lock_unc.down)] {
        let csv = format!("sample,xsec_pb,{column},unc\nTT_2L,{pb},0.9,{lock_side}\n");
        let json =
            format!(r#"{{"TT_2L": {{"xsec_pb": {pb}, "{column}": 0.9, "unc": {lock_side}}}}}"#);
        let csv_report = audit_table_against_lock(&csv, TableFormat::Csv, &lock, 1e-6).unwrap();
        let json_report = audit_table_against_lock(&json, TableFormat::Json, &lock, 1e-6).unwrap();
        let csv_row = csv_report
            .rows
            .iter()
            .find(|row| row.name == "TT_2L")
            .unwrap();
        let json_row = json_report
            .rows
            .iter()
            .find(|row| row.name == "TT_2L")
            .unwrap();
        assert_eq!(csv_row.status, TableAuditStatus::UncDrift, "{csv}");
        assert_eq!(
            csv_row, json_row,
            "CSV and JSON audit rows diverged for {column}+unc"
        );
        if column == "unc_up" {
            assert_eq!(csv_row.table_unc_up_rel, Some(0.9));
            assert_eq!(csv_row.table_unc_down_rel, None);
        } else {
            assert_eq!(csv_row.table_unc_down_rel, Some(0.9));
            assert_eq!(csv_row.table_unc_up_rel, None);
        }

        let csv_fallback = format!("sample,xsec_pb,{column},unc\nTT_2L,{pb},,0.9\n");
        let json_fallback =
            format!(r#"{{"TT_2L": {{"xsec_pb": {pb}, "{column}": "", "unc": 0.9}}}}"#);
        let csv_fb =
            audit_table_against_lock(&csv_fallback, TableFormat::Csv, &lock, 1e-6).unwrap();
        let json_fb =
            audit_table_against_lock(&json_fallback, TableFormat::Json, &lock, 1e-6).unwrap();
        let csv_fb_row = csv_fb.rows.iter().find(|row| row.name == "TT_2L").unwrap();
        let json_fb_row = json_fb.rows.iter().find(|row| row.name == "TT_2L").unwrap();
        assert_eq!(
            csv_fb_row.status,
            TableAuditStatus::UncDrift,
            "{csv_fallback}"
        );
        assert_eq!(csv_fb_row.table_unc_down_rel, Some(0.9));
        assert_eq!(csv_fb_row.table_unc_up_rel, Some(0.9));
        assert_eq!(csv_fb_row, json_fb_row);
    }
}

// ============================================================================
// Units
// ============================================================================

#[test]
fn unit_conversions_report_overflow_and_underflow() {
    use XsecUnit::{Fb, Mb, Nb, Pb};

    for unit in [Mb, Nb, Pb, Fb] {
        for bad in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(
                CrossSection::from_unit(bad, unit).is_err(),
                "{bad} {unit:?}"
            );
        }
        for bad in [f64::NAN, f64::INFINITY] {
            assert!(CrossSection::from_unit_signed(bad, unit).is_err());
        }
    }
    let overflow = CrossSection::from_mb(1e300).unwrap_err().to_string();
    assert!(overflow.contains("overflows"), "{overflow}");
    let underflow = CrossSection::from_fb(5e-324).unwrap_err().to_string();
    assert!(underflow.contains("underflows"), "{underflow}");
    assert!(CrossSection::from_unit_signed(-1e300, Mb).is_err());
    // An interference term may vanish.
    assert_eq!(
        CrossSection::from_unit_signed(5e-324, Fb).unwrap().pb(),
        0.0
    );

    let largest = CrossSection::from_pb(f64::MAX).unwrap();
    assert!(largest.checked_add(largest).is_err());
    assert!(largest.checked_scale(1.5).is_err());
    let smallest = CrossSection::from_pb(5e-324).unwrap();
    assert!(smallest.checked_scale(0.1).is_err());
    for factor in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert!(smallest.checked_scale(factor).is_err(), "{factor}");
    }

    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert!(
            Luminosity::from_unit(bad, LumiUnit::InvFb).is_err(),
            "{bad}"
        );
    }
    assert!(Luminosity::from_inv_fb(1e306).is_err());
    for bad in [0.0, -13.6, f64::NAN, f64::INFINITY, 1e12] {
        assert!(SqrtSGeV::from_tev(bad).is_err(), "{bad} TeV");
    }
}

// ============================================================================
// Tampering
// ============================================================================

/// JSON pointers to every value in a document.
fn leaves(value: &Value, path: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (key, child) in map {
                let key = key.replace('~', "~0").replace('/', "~1");
                leaves(child, &format!("{path}/{key}"), found);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, child) in items.iter().enumerate() {
                leaves(child, &format!("{path}/{index}"), found);
            }
        }
        _ => found.push(path.to_string()),
    }
}

/// Mutate each JSON leaf value one at a time and return paths whose mutation is accepted.
fn unnoticed_changes(document: &str, accepts: impl Fn(&str) -> bool) -> Vec<String> {
    assert!(accepts(document));
    let original: Value = serde_json::from_str(document).unwrap();
    let mut paths = Vec::new();
    leaves(&original, "", &mut paths);
    assert!(paths.len() > 20);
    paths.retain(|path| {
        let mut changed = original.clone();
        let leaf = changed.pointer_mut(path).unwrap();
        *leaf = match leaf.take() {
            Value::Null => json!(1),
            Value::Bool(flag) => json!(!flag),
            Value::Number(number) => json!(number.as_f64().unwrap() * 1.001 + 1e-9),
            Value::String(text) => json!(format!("{text}x")),
            other => json!([other]),
        };
        accepts(&changed.to_string())
    });
    paths
}

#[test]
fn changing_any_single_value_of_a_sealed_document_is_detected() {
    let docs = documents();
    let lock = docs.lock.to_canonical_json().unwrap();
    let ledger = docs.ledger.to_canonical_json().unwrap();
    let plan = docs.plan.to_canonical_json().unwrap();
    let none: Vec<String> = Vec::new();
    assert_eq!(
        unnoticed_changes(&lock, |t| LockFile::from_json_str(t).is_ok()),
        none
    );
    assert_eq!(
        unnoticed_changes(&ledger, |t| NormLedger::from_json_str(t).is_ok()),
        none
    );
    assert_eq!(
        unnoticed_changes(&plan, |t| ReweightPlan::from_json_str(t).is_ok()),
        none
    );
}

/// A newer document names its schema even when it also has fields this version does not know.
#[test]
fn documents_of_another_schema_say_so() {
    let docs = documents();
    let read_lock = |text: &str| LockFile::from_json_str(text).map(drop);
    let read_ledger = |text: &str| NormLedger::from_json_str(text).map(drop);
    let read_plan = |text: &str| ReweightPlan::from_json_str(text).map(drop);
    type Reader<'a> = &'a dyn Fn(&str) -> hep_xsec::Result<()>;
    let documents: [(String, Reader<'_>); 3] = [
        (docs.lock.to_canonical_json().unwrap(), &read_lock),
        (docs.ledger.to_canonical_json().unwrap(), &read_ledger),
        (docs.plan.to_canonical_json().unwrap(), &read_plan),
    ];
    for (text, read) in &documents {
        for path in ["/schema", "/payload/schema"] {
            for extra_field in [false, true] {
                let mut document: Value = serde_json::from_str(text).unwrap();
                *document.pointer_mut(path).unwrap() = json!("xsec-future/9");
                if extra_field {
                    document["payload"]["novelty"] = json!(1);
                }
                let err = read(&document.to_string()).unwrap_err().to_string();
                assert!(err.contains("schema 'xsec-future/9'"), "{err}");
            }
        }
        // A repeated key counts with its last value, wherever it is read.
        let repeated = text.replacen('{', "{\"schema\":\"xsec-future/9\",", 1);
        read(&repeated).unwrap();
        let repeated = format!("{},\"schema\":\"xsec-future/9\"}}", &text[..text.len() - 1]);
        assert!(read(&repeated).is_err());
    }
}

/// Digests are shortened for display. A pack digest is free text to a lockfile, so the cut must
/// not fall inside a character.
#[test]
fn non_ascii_digests_can_be_shown() {
    let registry = bundled_registry().unwrap();
    let ttbar = registry.lookup(
        "lhc-top:ttbar",
        SqrtSGeV::from_tev(13.6).unwrap(),
        &params(&[]),
    );
    let derivation = ttbar.unwrap().eval.provenance;
    let mut report = hep_xsec::ExplainReport::from_derivation(
        "title",
        None,
        derivation,
        None,
        BTreeMap::new(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let imported = json!({
        "kind": "imported", "pack_id": "p", "edition": "1", "entry_id": "p:x", "value": 1.0,
        "unit": "pb", "file": "f.json", "sha256": "aαααααααααααααα", "location": "row 1",
        "importer": "xsdb",
    });
    report.derivation = serde_json::from_value::<Derivation>(imported).unwrap();
    assert!(report.render_text().contains("sha256=aααααααααααα)"));

    let mut lock = documents().lock;
    lock.lock_sha256 = "é".repeat(20);
    assert!(export_table(&lock, &LatexOptions::new()).is_err());
}

// ============================================================================
// Text that reaches an exporter
// ============================================================================

/// Number of `{` minus number of `}`, ignoring escaped braces.
fn brace_balance(tex: &str) -> i32 {
    let unescaped = tex
        .replace("\\\\", "")
        .replace("\\{", "")
        .replace("\\}", "");
    let count = |brace| unescaped.matches(brace).count() as i32;
    count('{') - count('}')
}

/// A document whose digest is right can still contradict itself.
#[test]
fn resealed_documents_that_contradict_themselves_are_refused() {
    let Documents {
        lock,
        registry,
        plan,
        ..
    } = documents();

    let weights = "sum_gen_weights = 9000000.0";
    let squares = format!("{weights}\nsum_gen_weights_sq = 10000000.0");
    let manifest = LedgerManifest::from_toml_str(&LEDGER.replace(weights, &squares)).unwrap();
    let ledger = build_ledger(&manifest, &lock, Some(&registry), LedgerOptions::default());
    let payload = serde_json::to_value(ledger.unwrap().ledger.payload).unwrap();
    let reload_ledger = |changes: &[(&str, Value)]| {
        let mut payload = payload.clone();
        for (field, value) in changes {
            payload["samples"]["TT_2L"][field] = value.clone();
        }
        let sealed = NormLedger::from_payload(serde_json::from_value(payload).unwrap())?;
        NormLedger::from_json_str(&serde_json::to_string(&sealed).unwrap())
    };
    reload_ledger(&[]).unwrap();
    // The effective number of events is 8,100,000.
    let slightly_too_many = json!(10_000_000.0 * (1.0 - 5e-7));
    for (changes, reason) in [
        (vec![("n_events_raw", json!(8_000_000))], "n_eff"),
        (
            vec![
                ("n_events_raw", json!(8_100_000)),
                ("sum_gen_weights_sq", slightly_too_many),
            ],
            "Cauchy-Schwarz",
        ),
        (
            vec![("sum_gen_weights_sq", json!(0.0))],
            "strictly positive",
        ),
        (vec![("mc_stat_rel", json!(0.5))], "mc_stat_rel"),
    ] {
        let err = reload_ledger(&changes).unwrap_err().to_string();
        assert!(err.contains(reason), "{changes:?}: {err}");
    }

    let reload_plan = |factor: f64| {
        let mut payload = plan.payload.clone();
        let entry = payload.entries.get_mut("TT_2L").unwrap();
        entry.scale_factor = entry.scale_factor.map(|scale| scale * factor);
        entry.derivation = None;
        let sealed = ReweightPlan::from_payload(payload)?;
        ReweightPlan::from_json_str(&serde_json::to_string(&sealed).unwrap())
    };
    reload_plan(1.0).unwrap();
    for (factor, reason) in [
        (1.0 + 1e-9, "disagrees with new_value / old_value"),
        (0.5, "disagrees with new_value / old_value"),
        (-1.0, "must be finite and > 0"),
    ] {
        let err = reload_plan(factor).unwrap_err().to_string();
        assert!(err.contains(reason), "{factor}: {err}");
    }
}

/// Cross sections computed with different top masses should not be added up unnoticed.
#[test]
fn different_top_masses_in_one_lock_are_reported() {
    let process = PACK.split_once("[[process]]").unwrap().1;
    let other = process.replace("\"signal\"", "\"other\"");
    for (second_mass, is_mixed) in [("172.5", false), ("173.0", true)] {
        let other = other.replace("172.5", second_mass);
        let mut registry = PackRegistry::new();
        let pack = Pack::from_toml_str(&format!("{PACK}\n[[process]]{other}"), |_| None);
        registry.mount(pack.unwrap()).unwrap();

        let sample = |slug: &str| {
            format!("[[sample]]\nname = {slug:?}\nsqrt_s_tev = 13.6\nprocess = \"toy:{slug}\"\n")
        };
        let manifest = ["schema = \"xsec-analysis/0\"\n".to_string()]
            .into_iter()
            .chain(["signal", "other"].map(sample));
        let manifest = AnalysisManifest::from_toml_str(&manifest.collect::<String>()).unwrap();
        let built = build_lock(&manifest, &registry, LockOptions::default()).unwrap();
        let found = &built.lint_report.diagnostics;
        let reported = found.iter().any(|lint| lint.code == "XS016");
        assert_eq!(reported, is_mixed, "{second_mass}: {found:?}");
    }
}

/// Combine reads a process called `125` as a process number.
#[test]
fn numeric_sample_names_are_not_process_numbers_in_a_datacard() {
    for (name, expected) in [("125", "proc_125"), ("-7", "proc_7"), ("m125", "m125")] {
        let manifest = MANIFEST.replace("\"TT_2L\"", &format!("{name:?}"));
        let manifest = AnalysisManifest::from_toml_str(&manifest).unwrap();
        let registry = bundled_registry().unwrap();
        let lock = build_lock(&manifest, &registry, LockOptions::default());
        let options = CombineOptions::new().with_signal_processes(vec!["ggF_offnode".to_string()]);
        let export =
            build_combine_from_lock(&lock.unwrap().lock, Some(&registry), &options).unwrap();
        let card = export_combine_datacard(&export, &options).unwrap();
        let names = card
            .lines()
            .find(|line| line.starts_with("process"))
            .unwrap();
        let names: Vec<_> = names.split_whitespace().skip(1).collect();
        assert!(names.contains(&expected), "{name}: {names:?}");
    }
}

/// BibTeX counts every brace of a field, even one after a backslash.
#[test]
fn accents_next_to_braces_keep_bibtex_balanced() {
    for accent in ['\u{301}', '\u{302}', '\u{303}', '\u{304}'] {
        for text in ["{?", "}?", "a{?b", "{?}?", "\\?", "?"] {
            let title = text.replace('?', &accent.to_string());
            let mut payload = documents().lock.payload;
            let source = payload.sources.values_mut().next().unwrap();
            source.key = title.clone();
            source.bibtex = None;
            let entries = export_bibtex(&LockFile::from_payload(payload).unwrap());
            let (opened, closed) = (entries.matches('{').count(), entries.matches('}').count());
            assert_eq!(opened, closed, "{title:?}: {entries}");
        }
    }
}

/// Special characters in sample names must be escaped so each sample stays on a single table row.
#[test]
fn hostile_sample_names_stay_on_one_table_row() {
    let hostile = [
        "a & b",
        "50% off",
        "x\\y",
        "$1",
        "a_b^c",
        "#1",
        "é\u{301}",
        "~",
        "a|b",
    ];
    for name in hostile {
        let quoted = Value::String(name.to_string()).to_string();
        let manifest = MANIFEST.replace("\"TT_2L\"", &quoted);
        let manifest = AnalysisManifest::from_toml_str(&manifest).unwrap();
        let registry = bundled_registry().unwrap();
        let lock = build_lock(&manifest, &registry, LockOptions::default());
        let lock = lock.unwrap().lock;
        assert!(lock.payload.samples.contains_key(name));

        let render = |format| {
            let options = LatexOptions::new().with_format(format);
            hep_xsec::export::export_table_resolved(&lock, Some(&registry), &options).unwrap()
        };
        let latex = render(LatexTableFormat::Latex);
        assert_eq!(brace_balance(&latex), 0, "{name:?}");
        let rows = latex
            .lines()
            .filter(|line| line.starts_with("\\raggedright"));
        let columns: BTreeSet<usize> = rows
            .map(|row| row.replace("\\&", "").matches('&').count())
            .collect();
        assert_eq!(columns.len(), 1, "{name:?}: {latex}");

        let markdown = render(LatexTableFormat::Markdown);
        let rows = markdown.lines().filter(|line| line.starts_with('|'));
        let columns: BTreeSet<usize> = rows
            .map(|row| row.replace("\\|", "").matches('|').count())
            .collect();
        assert_eq!(columns.len(), 1, "{name:?}: {markdown}");
    }
}

#[test]
fn provenance_sums_reject_values_that_disagree_with_their_derivation() {
    let registry = bundled_registry().unwrap();
    let energy = SqrtSGeV::from_tev(13.6).unwrap();
    let found = registry
        .lookup("lhc-top:ttbar", energy, &params(&[]))
        .unwrap();
    let term = |xsec| ProvenanceSumTerm {
        pack_id: "lhc-top",
        xsec,
        unc: &found.eval.unc,
        derivation: &found.eval.provenance,
    };
    let sum = |terms: &[ProvenanceSumTerm<'_>]| {
        TheoryUnc::sum_processes_with_provenance(terms, &BTreeSet::new())
    };
    let doubled = sum(&[term(found.eval.xsec), term(found.eval.xsec)]).unwrap();
    assert_eq!(doubled.xsec.pb(), 2.0 * found.eval.xsec.pb());
    let recomputed = doubled.derivation.recompute_value().unwrap();
    assert!((recomputed / doubled.xsec.pb() - 1.0).abs() < 1e-12);

    let forged = found.eval.xsec.checked_scale(1.01).unwrap();
    assert!(sum(&[term(forged)]).is_err());
    assert!(sum(&[]).is_err());
}

// ============================================================================
// Command line
// ============================================================================

#[cfg(feature = "cli")]
mod command_line {
    use std::process::{Command, Output};

    fn run(args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hep-xsec"));
        command.args(args).output().unwrap()
    }

    /// Assert the command exits with code 1, emits an error on stderr, and writes nothing to stdout.
    fn assert_refused(args: &[&str]) -> String {
        let output = run(args);
        let message = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {message}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!message.trim().is_empty(), "{args:?}");
        assert!(!message.contains("panicked"), "{args:?}: {message}");
        message
    }

    #[test]
    fn import_dash_output_writes_to_stdout() {
        let table = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pmg_real_format_mc15_excerpt.txt"
        );
        let dir = std::env::temp_dir().join(format!("hep_xsec_import_dash_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let args = ["import", "pmg", table, "--sqrt-s", "13.6"];
        let plain = run(&args);
        let dash = Command::new(env!("CARGO_BIN_EXE_hep-xsec"))
            .current_dir(&dir)
            .args([&args[..], &["-o", "-"]].concat())
            .output()
            .unwrap();
        let created_dash = dir.join("-").exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dash.status.success());
        assert_eq!(plain.stdout, dash.stdout);
        assert!(
            !created_dash,
            "'-o -' must write to stdout, not create a file named '-'"
        );
    }

    #[test]
    fn impossible_arguments_are_refused() {
        let lookup = ["lookup", "lhc-top:ttbar"];
        for extra in [
            &["--sqrt-s", "nan"][..],
            &["--sqrt-s", "inf"],
            &["--sqrt-s", "-13.6"],
            &["--sqrt-s", "0"],
            &["--sqrt-s", "13.6x"],
            &["--sqrt-s", ""],
            &["--sqrt-s"],
            &["--sqrt-s", "13.6", "--m-h", "nan"],
            &["--sqrt-s", "13.6", "--no-such-flag"],
            &["--sqrt-s", "13.6", "extra"],
        ] {
            assert_refused(&[&lookup[..], extra].concat());
        }
        assert_refused(&["no-such-command"]);
        assert_refused(&["lookup", "", "--sqrt-s", "13.6"]);
        assert_refused(&["lookup", "lhc-top:t\u{301}t", "--sqrt-s", "13.6"]);
        assert_refused(&["check", "/no/such/table.csv"]);
        assert_refused(&["lock", "/no/such/manifest.toml"]);
    }

    /// Boolean switches must reject `=value` syntax instead of silently ignoring the value.
    #[test]
    fn switches_do_not_take_values() {
        let plain = run(&["about", "--json"]);
        assert!(plain.status.success());
        for args in [&["about", "--json=false"][..], &["packs", "--json=0"]] {
            assert_refused(args);
        }
    }
}
